#if os(macOS)
import SwiftUI
import SweepVPNKit

/// Settings ▸ General on the Mac.
struct MacSettingsSection: View {
    @ObservedObject var model: VPNViewModel
    /// Only the WARP build has the Connect button these act on.
    var showsConnectionToggles: Bool
    @State private var launchAtLogin = LoginItem.isEnabled
    @State private var needsApproval = LoginItem.needsApproval
    @State private var error: String?

    var body: some View {
        RowGroup(title: "General") {
            SwitchRow(title: "Open Sweep at login", isOn: Binding(
                get: { launchAtLogin },
                set: { enabled in
                    error = nil
                    do { try LoginItem.setEnabled(enabled) } catch {
                        self.error = error.localizedDescription
                    }
                    launchAtLogin = LoginItem.isEnabled
                    needsApproval = LoginItem.needsApproval
                }))
            if needsApproval {
                problem("To finish, allow Sweep in System Settings ▸ General ▸ Login Items.", Palette.warning)
            } else if let error {
                problem(error, Palette.danger)
            }
            if showsConnectionToggles {
                RowDivider()
                SwitchRow(title: "Connect when Sweep opens", detail: "macOS still asks for permission.",
                          isOn: $model.connectOnOpenEnabled)
                RowDivider()
                SwitchRow(title: "Alert me if the VPN drops",
                          detail: "One notification after about a minute down, while Sweep is open.",
                          isOn: Binding(get: { model.dropAlertEnabled }, set: { model.setDropAlert($0) }))
                if model.dropAlertDenied {
                    problem("To get the alert, allow notifications for Sweep in System Settings ▸ Notifications.",
                            Palette.warning)
                }
            }
        }
    }

    private func problem(_ text: String, _ color: Color) -> some View {
        Text(text).noteStyle(color).padding(.horizontal, 16).padding(.bottom, 10)
    }
}
#endif
