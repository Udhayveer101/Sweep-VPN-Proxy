import Foundation
import Network

/// "Am I protected?" and the speed test behind the home screen's "Check
/// connection" link. App side only and display only: nothing here is stored,
/// logged, or fed into server choice.
struct ConnectionCheck: Sendable {
    var host = "speed.cloudflare.com"
    var port: UInt16 = 443
    var tls = true
    var downloadBytes = 25_000_000
    var uploadBytes = 10_000_000
    var timeLimit: TimeInterval = 10

    struct Trace: Equatable, Sendable {
        var warp: Bool
        var country: String?
    }

    struct Failed: Error {}

    /// Cloudflare's `/cdn-cgi/trace`: one `key=value` per line. Without a
    /// `warp=` line there is no answer, which is not the same as "off".
    static func parseTrace(_ text: String) -> Trace? {
        var fields: [String: String] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            let pair = line.split(separator: "=", maxSplits: 1)
            if pair.count == 2 { fields[String(pair[0])] = String(pair[1]) }
        }
        guard let warp = fields["warp"] else { return nil }
        // "plus" is a WARP+ account.
        return Trace(warp: warp == "on" || warp == "plus", country: fields["loc"])
    }

    static func mbps(bytes: Int, seconds: TimeInterval) -> Double? {
        guard bytes > 0, seconds > 0 else { return nil }
        return Double(bytes) * 8 / seconds / 1_000_000
    }

    /// What a speed result may be called, from the check before and after it.
    static func label(before: Trace?, after: Trace?) -> String {
        guard let before, let after else { return "Couldn't check whether the VPN was on." }
        if before.warp != after.warp { return "The connection changed during the test. Run it again." }
        return after.warp ? "Measured with VPN" : "Measured without VPN"
    }

    func trace() async -> Trace? {
        let reply = try? await request("GET", "/cdn-cgi/trace", keepBody: true)
        return reply.flatMap { Self.parseTrace(String(decoding: $0.body, as: UTF8.self)) }
    }

    /// Mbps, or nil if nothing could be measured.
    func download() async -> Double? {
        let reply = try? await request("GET", "/__down?bytes=\(downloadBytes)")
        return reply.flatMap { Self.mbps(bytes: $0.bytes, seconds: $0.seconds) }
    }

    func upload() async -> Double? {
        let reply = try? await request("POST", "/__up", sending: uploadBytes)
        return reply.flatMap { Self.mbps(bytes: $0.bytes, seconds: $0.seconds) }
    }

    private struct Reply {
        var body = Data()
        var bytes = 0
        var seconds: TimeInterval = 0
    }

    /// One HTTP/1.1 request on its own connection. Written over Network.framework
    /// because URLSession cannot be held to IPv4, and on a network with IPv6
    /// that traffic leaves outside the tunnel. Running out of time is not an
    /// error: the reply covers the bytes moved so far.
    private func request(_ method: String, _ path: String, sending: Int = 0,
                         keepBody: Bool = false) async throws -> Reply {
        let parameters: NWParameters = tls ? .tls : .tcp
        (parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options)?.version = .v4
        let connection = NWConnection(host: NWEndpoint.Host(host),
                                      port: NWEndpoint.Port(rawValue: port)!, using: parameters)
        let queue = DispatchQueue(label: "com.sweep.vpn.check")
        let deadline = DispatchWorkItem { connection.cancel() }
        let started = Date()
        queue.asyncAfter(deadline: .now() + timeLimit, execute: deadline)
        // A request cut off by the deadline measured something; one the server
        // or the network cut off did not.
        let timedOut = { Date().timeIntervalSince(started) >= timeLimit - 0.1 }
        defer {
            deadline.cancel()
            connection.cancel()
        }
        return try await withTaskCancellationHandler {
            connection.start(queue: queue)
            var head = "\(method) \(path) HTTP/1.1\r\nHost: \(host)\r\nUser-Agent: SweepVPN\r\nConnection: close\r\n"
            if sending > 0 { head += "Content-Type: application/octet-stream\r\nContent-Length: \(sending)\r\n" }
            try await Self.send(Data((head + "\r\n").utf8), on: connection)

            var reply = Reply()
            let uploadStart = Date()
            var sent = 0
            if sending > 0 {
                let chunk = Data(count: 64 * 1024)
                do {
                    while sent < sending {
                        let part = chunk.prefix(sending - sent)
                        try await Self.send(part, on: connection)
                        sent += part.count
                    }
                } catch {
                    guard timedOut() else { throw error }
                    // ponytail: counts bytes handed to the socket, so a cut-off
                    // upload reads high by one send buffer.
                    reply.bytes = sent
                    reply.seconds = Date().timeIntervalSince(uploadStart)
                    return reply
                }
            }

            var header = Data()
            var bodyStart: Date?
            var expected = Int.max
            while true {
                let (data, done) = await Self.receive(on: connection)
                if let data {
                    if bodyStart == nil {
                        header.append(data)
                        if let end = header.range(of: Data("\r\n\r\n".utf8)) {
                            let text = String(decoding: header[..<end.lowerBound], as: UTF8.self).lowercased()
                            let lines = text.components(separatedBy: "\r\n")
                            guard lines.first?.split(separator: " ").dropFirst().first == "200" else { throw Failed() }
                            expected = lines.first { $0.hasPrefix("content-length:") }
                                .flatMap { Int($0.dropFirst(15).trimmingCharacters(in: .whitespaces)) } ?? Int.max
                            bodyStart = Date()
                            let rest = header[end.upperBound...]
                            reply.bytes += rest.count
                            if keepBody { reply.body.append(rest) }
                        }
                    } else {
                        reply.bytes += data.count
                        if keepBody { reply.body.append(data) }
                    }
                    if let bodyStart { reply.seconds = Date().timeIntervalSince(bodyStart) }
                }
                if done || (bodyStart != nil && reply.bytes >= expected) { break }
            }
            if sending > 0 {
                // Timed to the server's answer: that is when it has it all. No
                // answer in time counts the bytes handed over.
                guard bodyStart != nil || timedOut() else { throw Failed() }
                reply.bytes = sent
                reply.seconds = (bodyStart ?? Date()).timeIntervalSince(uploadStart)
            } else if bodyStart == nil {
                throw Failed()
            }
            return reply
        } onCancel: {
            connection.cancel()
        }
    }

    private static func send(_ data: Data, on connection: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (done: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error { done.resume(throwing: error) } else { done.resume() }
            })
        }
    }

    /// `done` covers both a clean end and an error: either way no more is coming.
    private static func receive(on connection: NWConnection) async -> (Data?, done: Bool) {
        await withCheckedContinuation { next in
            connection.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { data, _, complete, error in
                next.resume(returning: (data, done: complete || error != nil))
            }
        }
    }
}
