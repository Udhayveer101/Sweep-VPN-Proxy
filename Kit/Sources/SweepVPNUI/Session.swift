import Foundation
#if os(macOS)
import UserNotifications
#endif

/// What the app keeps about the current connection, for the Check connection
/// sheet and the drop alert. Display only: nothing here reaches the tunnel.
struct UsageMeter: Equatable {
    private(set) var total: UInt64 = 0
    private var interface = ""
    private var lastIn: UInt64 = 0
    private var lastOut: UInt64 = 0

    /// Feeds one reading of the tunnel interface's counters. A new interface,
    /// or a counter that went backwards (usque restarted, or the 32-bit counter
    /// wrapped), counts from zero.
    mutating func add(interface name: String, received: UInt64, sent: UInt64) {
        let same = name == interface
        total += same && received >= lastIn ? received - lastIn : received
        total += same && sent >= lastOut ? sent - lastOut : sent
        (interface, lastIn, lastOut) = (name, received, sent)
    }
}

/// Decides when the drop alert is due. Flows die and heal every few minutes on
/// some networks, so only a whole minute down counts.
struct DropWatch: Equatable {
    static let limit: TimeInterval = 60
    /// Time asleep must not count as time down.
    static let longestStep: TimeInterval = 30

    private var armed = false
    private var fired = false
    private var down: TimeInterval?

    /// `up` is whether the VPN was carrying traffic just now, `elapsed` the time
    /// since the previous look. True once per outage.
    mutating func observe(up: Bool, elapsed: TimeInterval) -> Bool {
        if up {
            armed = true
            fired = false
            down = nil
            return false
        }
        // A connection that never came up is on screen already.
        guard armed else { return false }
        let total = down.map { $0 + min(max(elapsed, 0), Self.longestStep) } ?? 0
        down = total
        guard !fired, total >= Self.limit else { return false }
        fired = true
        return true
    }
}

/// How long this connection has been up and what it has carried.
struct SessionSummary: Equatable {
    var time: String
    var data: String?

    /// "1 h 12 min, 340 MB used"
    var line: String { data.map { "\(time), \($0) used" } ?? time }

    /// nil when not connected.
    init?(since: Date?, now: Date, bytes: UInt64?) {
        guard let since else { return nil }
        let minutes = max(0, Int(now.timeIntervalSince(since) / 60))
        time = minutes < 1 ? "Under a minute"
            : minutes < 60 ? "\(minutes) min"
            : "\(minutes / 60) h \(minutes % 60) min"
        data = bytes.map { ByteCountFormatter.string(fromByteCount: Int64(clamping: $0), countStyle: .file) }
    }
}

/// "Connect on open": only once per launch, only when set up, and never on top
/// of a connection that is already there.
func shouldConnectOnOpen(enabled: Bool, registered: Bool, active: Bool, done: Bool) -> Bool {
    enabled && registered && !active && !done
}

#if os(macOS)
/// Counters of the utun that carries this Mac's internet traffic.
enum TunnelCounters {
    static func read() -> (interface: String, received: UInt64, sent: UInt64)? {
        // The address this Mac would use to reach the internet is the tunnel's
        // while gaming mode holds the route. A UDP connect sends nothing.
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var target = sockaddr_in()
        target.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        target.sin_family = sa_family_t(AF_INET)
        target.sin_port = UInt16(9).bigEndian
        target.sin_addr.s_addr = inet_addr("200.1.1.1")   // gamemode.sh's probe address
        var local = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let found = withUnsafeMutablePointer(to: &target) { target in
            target.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, length) == 0 }
        } && withUnsafeMutablePointer(to: &local) { local in
            local.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) == 0 }
        }
        guard found else { return nil }

        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return nil }
        defer { freeifaddrs(list) }
        let all = sequence(first: first, next: { $0.pointee.ifa_next }).map(\.pointee)

        guard let name = all.first(where: { entry in
            guard let address = entry.ifa_addr, address.pointee.sa_family == UInt8(AF_INET) else { return false }
            return address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                $0.pointee.sin_addr.s_addr == local.sin_addr.s_addr
            }
        }).map({ String(cString: $0.ifa_name) }), name.hasPrefix("utun") else { return nil }

        guard let data = all.first(where: {
            $0.ifa_addr?.pointee.sa_family == UInt8(AF_LINK) && String(cString: $0.ifa_name) == name
        })?.ifa_data?.assumingMemoryBound(to: if_data.self).pointee else { return nil }
        return (name, UInt64(data.ifi_ibytes), UInt64(data.ifi_obytes))
    }
}

/// The one notification the drop alert posts.
final class DropNotifier: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable {
    static let shared = DropNotifier()

    /// Asks macOS for permission the first time. False if the user said no.
    func authorize() async -> Bool {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        return (try? await center.requestAuthorization(options: [.alert, .sound])) ?? false
    }

    func post() {
        let content = UNMutableNotificationContent()
        content.title = "Sweep VPN is down"
        content.body = "It has not been connected for about a minute. Open Sweep to check."
        content.sound = .default
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.add(UNNotificationRequest(identifier: "sweep.drop", content: content, trigger: nil))
    }

    // Without this macOS swallows the alert while Sweep is the front app.
    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                willPresent notification: UNNotification) async
        -> UNNotificationPresentationOptions { [.banner, .sound] }
}
#endif
