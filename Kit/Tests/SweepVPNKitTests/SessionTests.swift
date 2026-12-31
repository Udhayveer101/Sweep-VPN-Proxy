import XCTest
import SweepVPNKit
@testable import SweepVPNUI

final class SessionTests: XCTestCase {
    func testConnectOnOpenNeedsTheToggleASetUpAndNothingRunning() {
        XCTAssertTrue(shouldConnectOnOpen(enabled: true, registered: true, active: false, done: false))
        XCTAssertFalse(shouldConnectOnOpen(enabled: false, registered: true, active: false, done: false))
        XCTAssertFalse(shouldConnectOnOpen(enabled: true, registered: false, active: false, done: false))
        XCTAssertFalse(shouldConnectOnOpen(enabled: true, registered: true, active: true, done: false))
        XCTAssertFalse(shouldConnectOnOpen(enabled: true, registered: true, active: false, done: true))
    }

    func testUsageSurvivesARestartOfTheTunnel() {
        var meter = UsageMeter()
        meter.add(interface: "utun4", received: 100, sent: 10)
        meter.add(interface: "utun4", received: 300, sent: 30)   // +220
        meter.add(interface: "utun4", received: 50, sent: 5)     // counters restarted
        meter.add(interface: "utun5", received: 60, sent: 6)     // a new interface
        XCTAssertEqual(meter.total, 110 + 220 + 55 + 66)
    }

    func testDropAlertStaysQuietUntilAMinuteDownAndFiresOnce() {
        var watch = DropWatch()
        for _ in 0..<20 {
            XCTAssertFalse(watch.observe(up: false, elapsed: 15), "never came up")
        }
        _ = watch.observe(up: true, elapsed: 15)
        for _ in 0..<3 { XCTAssertFalse(watch.observe(up: false, elapsed: 15)) }   // a brief drop
        _ = watch.observe(up: true, elapsed: 15)
        let fired = (0..<12).filter { _ in watch.observe(up: false, elapsed: 15) }
        XCTAssertEqual(fired, [4])
    }

    func testDropAlertDoesNotCountTimeAsleep() {
        var watch = DropWatch()
        _ = watch.observe(up: true, elapsed: 1)
        _ = watch.observe(up: false, elapsed: 1)
        XCTAssertFalse(watch.observe(up: false, elapsed: 8 * 3600))
    }

    func testSessionSummaryText() {
        let now = Date()
        XCTAssertNil(SessionSummary(since: nil, now: now, bytes: 5))
        XCTAssertEqual(SessionSummary(since: now.addingTimeInterval(-20), now: now, bytes: nil)?.line, "Under a minute")
        XCTAssertEqual(SessionSummary(since: now.addingTimeInterval(-72 * 60), now: now, bytes: nil)?.line, "1 h 12 min")
        let used = SessionSummary(since: now.addingTimeInterval(-300), now: now, bytes: 340_000_000)!
        XCTAssertEqual(used.time, "5 min")
        XCTAssertTrue(used.line.hasPrefix("5 min, 340") && used.line.hasSuffix(" used"), used.line)
    }

    #if os(macOS)
    /// Disconnecting by hand ends the time and the alert with it.
    @MainActor func testDisconnectClearsTheSession() {
        let model = VPNViewModel(configurator: VPNConfigurator(bundleIdentifier: "com.sweep.vpn.mac.tunnel"))
        model.gameState = .running
        XCTAssertNotNil(model.connectedSince)
        model.gameState = .stopped
        XCTAssertNil(model.connectedSince)
        XCTAssertNil(model.sessionTask)
    }
    #endif
}
