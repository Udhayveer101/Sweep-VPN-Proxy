import NetworkExtension
import XCTest

final class VPNSwitchTests: XCTestCase {
    private let since = Date(timeIntervalSince1970: 1)

    private func state(_ status: NEVPNStatus, _ date: Date? = nil) -> VPNSwitch.State {
        VPNSwitch.state(status, connectedDate: date)
    }

    func testPhaseAndSwitchPosition() {
        let cases: [(NEVPNStatus, VPNSwitch.Phase, Bool)] = [
            (.connected, .on, true), (.connecting, .connecting, true),
            (.reasserting, .connecting, true), (.disconnecting, .disconnecting, false),
            (.disconnected, .off, false), (.invalid, .off, false),
        ]
        for (status, phase, isOn) in cases {
            XCTAssertEqual(state(status).phase, phase, "status \(status.rawValue)")
            XCTAssertEqual(state(status).isOn, isOn, "status \(status.rawValue)")
            XCTAssertTrue(state(status).isSetUp)
        }
    }

    func testLooksAgainSoonOnlyWhileMoving() {
        XCTAssertEqual(state(.connecting).refreshAfter, 10)
        XCTAssertEqual(state(.disconnecting).refreshAfter, 10)
        // Healing: it has a connected date, so it must not spend the reload budget.
        XCTAssertEqual(state(.reasserting, since).refreshAfter, 900)
        XCTAssertEqual(state(.connected, since).refreshAfter, 900)
        XCTAssertEqual(state(.disconnected).refreshAfter, 900)
    }
}
