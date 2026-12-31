import AppIntents
import NetworkExtension
import WidgetKit

/// The Home Screen widget's and Control Center button's view of the WARP
/// tunnel. It only starts and stops the profile the app already saved.
enum VPNSwitch {
    /// `WarpController.providerBundleIdentifier`; the widget does not link the package.
    static let provider = "com.sweep.vpn.ios.warp"
    static let controlKind = "com.sweep.vpn.ios.widget.control"
    static let widgetKind = "com.sweep.vpn.ios.widget.home"

    struct NotSetUp: Error, CustomLocalizedStringResourceConvertible {
        var localizedStringResource: LocalizedStringResource { "Open Sweep and connect once first." }
    }

    private static func manager() async throws -> NETunnelProviderManager? {
        try await NETunnelProviderManager.loadAllFromPreferences().first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == provider
        }
    }

    enum Phase { case off, connecting, on, disconnecting }

    struct State: Sendable {
        var phase = Phase.off
        /// When the running tunnel came up; nil until it has.
        var since: Date?
        /// False until the app has saved its VPN profile.
        var isSetUp = true
        var isOn: Bool { phase == .on || phase == .connecting }
        /// How soon the widget should look again. A tunnel healing itself has
        /// been up before; it is not "on its way", so it waits like the rest.
        var refreshAfter: TimeInterval {
            (phase == .connecting && since == nil) || phase == .disconnecting ? 10 : 15 * 60
        }
    }

    static func state() async -> State {
        guard let connection = try? await manager()?.connection else { return State(isSetUp: false) }
        return state(connection.status, connectedDate: connection.connectedDate)
    }

    static func state(_ status: NEVPNStatus, connectedDate: Date?) -> State {
        switch status {
        case .connected: State(phase: .on, since: connectedDate)
        case .connecting, .reasserting: State(phase: .connecting, since: connectedDate)
        case .disconnecting: State(phase: .disconnecting)
        default: State()
        }
    }

    static func isOn() async -> Bool { await state().isOn }

    /// Waits, for 10 s at most, for the tunnel to get where it was sent.
    /// WidgetKit redraws when the intent returns (it refuses reloads before
    /// that), and a tunnel still on its way has no connected time to show.
    static func settle(_ on: Bool) async {
        for _ in 0..<40 {
            if await state().phase == (on ? .on : .off) { return }
            try? await Task.sleep(for: .milliseconds(250))
        }
    }

    static func set(_ on: Bool) async throws {
        guard let manager = try await manager() else { throw NotSetUp() }
        guard on else { return manager.connection.stopVPNTunnel() }
        // Another VPN app switching on turns this profile off.
        if !manager.isEnabled {
            manager.isEnabled = true
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
        }
        try manager.connection.startVPNTunnel()
    }
}

/// A `LiveActivityIntent` so iOS performs it in the app's process, in the
/// background, where the VPN entitlement lives. The app is not opened.
struct SetVPNIntent: SetValueIntent, LiveActivityIntent {
    static let title: LocalizedStringResource = "Turn Sweep VPN on or off"

    @Parameter(title: "Connected") var value: Bool

    init() {}
    init(_ on: Bool) { value = on }

    func perform() async throws -> some IntentResult {
        try await VPNSwitch.set(value)
        await VPNSwitch.settle(value)
        WidgetCenter.shared.reloadAllTimelines()
        if #available(iOS 18.0, *) { ControlCenter.shared.reloadAllControls() }
        return .result()
    }
}
