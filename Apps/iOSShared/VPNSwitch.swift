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

    static func isOn() async -> Bool {
        guard let status = try? await manager()?.connection.status else { return false }
        return status == .connected || status == .connecting || status == .reasserting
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
        WidgetCenter.shared.reloadAllTimelines()
        if #available(iOS 18.0, *) { ControlCenter.shared.reloadAllControls() }
        return .result()
    }
}
