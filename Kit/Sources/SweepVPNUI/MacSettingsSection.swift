#if os(macOS)
import SwiftUI
import SweepVPNKit

/// Settings ▸ General on the Mac.
struct MacSettingsSection: View {
    @ObservedObject var model: VPNViewModel
    /// Only the WARP build has the power button these act on.
    var showsConnectionToggles: Bool
    @State private var launchAtLogin = LoginItem.isEnabled
    @State private var needsApproval = LoginItem.needsApproval
    @State private var error: String?

    var body: some View {
        Section("General") {
            Toggle(isOn: Binding(
                get: { launchAtLogin },
                set: { enabled in
                    error = nil
                    do { try LoginItem.setEnabled(enabled) } catch {
                        self.error = error.localizedDescription
                    }
                    launchAtLogin = LoginItem.isEnabled
                    needsApproval = LoginItem.needsApproval
                })) {
                Text("Open Sweep at login")
                Text("On: Sweep opens when you sign in. Off: you open it yourself.")
            }
            if needsApproval {
                Text("To finish, allow Sweep in System Settings ▸ General ▸ Login Items.")
                    .font(.footnote).foregroundStyle(Midnight.warning)
            } else if let error {
                Text(error).font(.footnote).foregroundStyle(Midnight.danger)
            }
            if showsConnectionToggles {
                Toggle(isOn: $model.connectOnOpenEnabled) {
                    Text("Connect on open")
                    Text("On: connects when Sweep opens (macOS still asks permission). Off: waits for the power button.")
                }
                Toggle(isOn: Binding(get: { model.dropAlertEnabled }, set: { model.setDropAlert($0) })) {
                    Text("Alert me if the VPN drops")
                    Text("On: one notification after about a minute down, only while Sweep is open. Off: no alerts.")
                }
                if model.dropAlertDenied {
                    Text("To get the alert, allow notifications for Sweep in System Settings ▸ Notifications.")
                        .font(.footnote).foregroundStyle(Midnight.warning)
                }
            }
        }
    }
}
#endif
