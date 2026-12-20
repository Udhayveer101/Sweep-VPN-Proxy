import XCTest
import Network
@testable import SweepVPNUI

/// A one-request-per-connection HTTP server on loopback.
private final class StubServer: @unchecked Sendable {
    let listener: NWListener
    private let queue = DispatchQueue(label: "stub")

    init(status: String = "200 OK", body: Data) throws {
        listener = try NWListener(using: .tcp)
        let queue = self.queue
        listener.newConnectionHandler = { connection in
            connection.start(queue: queue)
            let request = Buffer()
            @Sendable func read() {
                connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, done, error in
                    request.data.append(data ?? Data())
                    if request.complete {
                        var reply = Data("HTTP/1.1 \(status)\r\nContent-Length: \(body.count)\r\n\r\n".utf8)
                        reply.append(body)
                        connection.send(content: reply, completion: .contentProcessed { _ in })
                    } else if !done, error == nil {
                        read()
                    }
                }
            }
            read()
        }
    }

    private final class Buffer: @unchecked Sendable {
        var data = Data()
        /// Headers, plus as much body as they announce.
        var complete: Bool {
            guard let end = data.range(of: Data("\r\n\r\n".utf8)) else { return false }
            let head = String(decoding: data[..<end.lowerBound], as: UTF8.self)
            let length = head.components(separatedBy: "\r\n")
                .first { $0.hasPrefix("Content-Length:") }
                .flatMap { Int($0.dropFirst(15).trimmingCharacters(in: .whitespaces)) } ?? 0
            return data.distance(from: end.upperBound, to: data.endIndex) >= length
        }
    }

    func start() async -> ConnectionCheck {
        await withCheckedContinuation { (ready: CheckedContinuation<Void, Never>) in
            listener.stateUpdateHandler = { [weak listener] state in
                if case .ready = state { listener?.stateUpdateHandler = nil; ready.resume() }
            }
            listener.start(queue: queue)
        }
        var check = ConnectionCheck()
        check.host = "127.0.0.1"
        check.port = listener.port!.rawValue
        check.tls = false
        check.uploadBytes = 300_000
        check.timeLimit = 5
        return check
    }
}

final class ConnectionCheckTests: XCTestCase {
    func testParseTrace() {
        XCTAssertEqual(ConnectionCheck.parseTrace("ip=203.0.113.1\nloc=IN\nwarp=on\n"),
                       .init(warp: true, country: "IN"))
        XCTAssertEqual(ConnectionCheck.parseTrace("warp=plus\nloc=DE")?.warp, true)
        XCTAssertEqual(ConnectionCheck.parseTrace("warp=off\n"), .init(warp: false, country: nil))
        // A captive portal or error page is "couldn't check", never "off".
        XCTAssertNil(ConnectionCheck.parseTrace("<html>sign in</html>"))
    }

    func testMbps() {
        XCTAssertEqual(ConnectionCheck.mbps(bytes: 1_250_000, seconds: 1), 10)
        XCTAssertNil(ConnectionCheck.mbps(bytes: 0, seconds: 1))
        XCTAssertNil(ConnectionCheck.mbps(bytes: 10, seconds: 0))
    }

    func testLabelOnlyClaimsWhatBothChecksSaw() {
        let on = ConnectionCheck.Trace(warp: true, country: "IN")
        let off = ConnectionCheck.Trace(warp: false, country: "IN")
        XCTAssertEqual(ConnectionCheck.label(before: on, after: on), "Measured with VPN")
        XCTAssertEqual(ConnectionCheck.label(before: off, after: off), "Measured without VPN")
        for (before, after) in [(on, off), (off, on), (nil, on), (on, nil)] as [(ConnectionCheck.Trace?, ConnectionCheck.Trace?)] {
            XCTAssertFalse(ConnectionCheck.label(before: before, after: after).hasPrefix("Measured"))
        }
    }

    func testTraceDownloadAndUploadOverLoopback() async throws {
        let trace = try StubServer(body: Data("loc=IN\nwarp=on\n".utf8))
        let check = await trace.start()
        let result = await check.trace()
        XCTAssertEqual(result, .init(warp: true, country: "IN"))

        let big = try StubServer(body: Data(count: 2_000_000))
        let bigCheck = await big.start()
        let down = await bigCheck.download()
        XCTAssertGreaterThan(down ?? 0, 0)
        let up = await bigCheck.upload()
        XCTAssertGreaterThan(up ?? 0, 0)
        trace.listener.cancel()
        big.listener.cancel()
    }

    func testRefusedRequestMeasuresNothing() async throws {
        let server = try StubServer(status: "429 Too Many Requests", body: Data("slow down".utf8))
        let check = await server.start()
        let down = await check.download()
        let up = await check.upload()
        let trace = await check.trace()
        XCTAssertNil(down)
        XCTAssertNil(up)
        XCTAssertNil(trace)
        server.listener.cancel()
    }

    /// The real endpoints, on request only: it moves about 35 MB.
    func testLiveEndpoints() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["SWEEP_LIVE_SPEED"] != nil,
                          "set SWEEP_LIVE_SPEED=1 to run")
        let check = ConnectionCheck()
        let trace = await check.trace()
        let down = await check.download()
        let up = await check.upload()
        print("live: warp=\(String(describing: trace?.warp)) down=\(down ?? -1) up=\(up ?? -1) Mbps")
        XCTAssertNotNil(trace)
        XCTAssertNotNil(down)
        XCTAssertNotNil(up)
    }
}
