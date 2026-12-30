import SwiftUI
import SweepVPNCore

/// First-run screen. On macOS it is the WARP setup guide, shown until this Mac
/// has a WARP registration, because the proxy does nothing without one. On iOS
/// it is permission priming: explain what the system dialog is about to ask
/// *before* it appears (vault 11-UX/Onboarding-And-Permission-Priming).
public struct OnboardingView: View {
    @ObservedObject var model: VPNViewModel
    @Environment(\.dismiss) private var dismiss

    public init(model: VPNViewModel) { self.model = model }

    public var body: some View {
        #if os(macOS)
        WarpSetupGuide(model: model, close: { dismiss() })
        #else
        if model.proxyOnly {
            WarpSetupGuide(model: model, close: { dismiss() })
        } else {
            primer
        }
        #endif
    }

    #if os(iOS)
    private var primer: some View {
        SetupPage(title: "Sweep VPN", detail: "No account, no logs, no third-party SDKs.") {
            point("Traffic is blocked when the tunnel is down",
                  "The kill switch fails closed: nothing loads rather than leaking.")
            RowDivider()
            point("It finds a route that works",
                  "If this network blocks WireGuard, Sweep tries QUIC, TLS and Shadowsocks on its own.")
            RowDivider()
            point("iOS will ask to add a VPN configuration",
                  "That system prompt is next. Sweep cannot connect without it.")
            RowDivider()
            point("One limit",
                  "On iOS, some traffic to Apple's own services can leave outside the tunnel. No app can change that.")
        } footer: {
            Button("Continue") {
                model.completeOnboarding()
                dismiss()
            }
            .buttonStyle(PillButtonStyle(solid: true, size: .main))
        }
    }

    private func point(_ title: String, _ detail: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).fontWeight(.semibold)
            Text(detail).noteStyle()
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
    #endif
}

/// Shield, title, one card and a footer: the frame of every first-run screen.
struct SetupPage<Card: View, Footer: View>: View {
    let title: String
    let detail: String
    @ViewBuilder var card: Card
    @ViewBuilder var footer: Footer

    var body: some View {
        VStack(spacing: 0) {
            ScrollView { content }
            HStack(spacing: 12) { footer }
                .buttonStyle(PillButtonStyle())
                .padding(.horizontal, 24).padding(.vertical, 16)
        }
    }

    /// Without the scroll view, so it can be rendered off-screen.
    var content: some View {
        VStack(alignment: .leading, spacing: 24) {
            VStack(alignment: .leading, spacing: 8) {
                SweepShield(phase: .off, width: 40).padding(.bottom, 12)
                Text(title).font(.system(size: Metrics.title, weight: .semibold)).tracking(-0.4)
                    .accessibilityAddTraits(.isHeader)
                Text(detail).foregroundStyle(Palette.sub)
            }
            .padding(.horizontal, 4)
            VStack(alignment: .leading, spacing: 0) { card }
                .frame(maxWidth: .infinity, alignment: .leading)
                .sweepCard()
        }
        .padding(.horizontal, Metrics.body < 17 ? 20 : 16).padding(.top, 32).padding(.bottom, 16)
    }
}

/// Step-by-step WARP setup for someone who has never opened a terminal. Every
/// value WARP needs is entered here; nothing has to be edited in code.
struct WarpSetupGuide: View {
    @ObservedObject var model: VPNViewModel
    let close: () -> Void

    @State private var acceptedTerms = false
    @State private var showExtras = false
    @State private var licenseKey = ""
    @State private var teamToken = ""

    var body: some View {
        page
            #if os(macOS)
            .frame(minWidth: 420, idealWidth: 440, minHeight: 560, idealHeight: 640)
            #endif
    }

    var page: SetupPage<some View, some View> {
        SetupPage(title: "Set up Sweep VPN", detail: "About a minute, and only once.") {
            step(1, "What you need", done: true) {
                Text("An internet connection. Cloudflare WARP is free and needs no account.")
            }
            RowDivider()
            step(2, "Register this \(DeviceNoun.current) with WARP", done: model.warpRegistered) { registration }
            RowDivider()
            step(3, "Connect", done: false) {
                #if os(iOS)
                Text("Tap Connect. The first time, iOS asks to add a VPN configuration: choose Allow. It keeps running after you close Sweep.")
                #else
                Text("Press Connect. macOS asks for Touch ID or your admin password, because every app and game goes through WARP. Sweep undoes the change when you disconnect or quit.")
                #endif
            }
        } footer: {
            Text(model.warpRegistered ? "WARP is set up on this \(DeviceNoun.current)."
                                      : "This guide comes back until WARP is registered.").noteStyle()
            Spacer(minLength: 0)
            Button(model.warpRegistered ? "Done" : "Set up later") {
                model.completeOnboarding()
                close()
            }
            .buttonStyle(PillButtonStyle(solid: model.warpRegistered))
            .keyboardShortcut(model.warpRegistered ? .defaultAction : .cancelAction)
        }
    }

    @ViewBuilder
    private var registration: some View {
        if model.warpRegistered {
            Text("Registered. You can connect now.")
            // A key that failed on the first try can still be added later.
            DisclosureGroup("Add a WARP+ license key", isExpanded: $showExtras) {
                VStack(alignment: .leading, spacing: 8) {
                    TextField("ab12cd34-ef56gh78-ij90kl12", text: $licenseKey).sweepField()
                    Button("Apply key") {
                        Task { await model.registerWarp(licenseKey: licenseKey, teamToken: "") }
                    }
                    .buttonStyle(PillButtonStyle())
                    .disabled(licenseKey.isEmpty || model.warpSetupBusy)
                }
                .padding(.top, 8)
            }
        } else {
            Text("This creates a free, anonymous WARP device. Its keys are saved only on this \(DeviceNoun.current).")
            DisclosureGroup("I have a WARP+ key or a team token", isExpanded: $showExtras) {
                VStack(alignment: .leading, spacing: 8) {
                    TextField("WARP+ license key", text: $licenseKey).sweepField()
                    Text("Only if you pay for WARP+. It is in the Cloudflare 1.1.1.1 app under Account ▸ Key.")
                        .noteStyle()
                    SecureField("Zero Trust team token", text: $teamToken).sweepField()
                    Text("Only if your company or school gave you a team name. Open https://<team-name>.cloudflareaccess.com/warp, sign in, and copy the token it shows.")
                        .noteStyle()
                }
                .padding(.top, 8)
            }
            TickRow(isOn: $acceptedTerms, name: "I accept Cloudflare's Terms and Privacy Policy") {
                Text(Self.terms)
            }
            .foregroundStyle(Palette.ink)
            HStack(spacing: 10) {
                Button(model.warpSetupBusy ? "Registering" : "Register") {
                    Task { await model.registerWarp(licenseKey: licenseKey, teamToken: teamToken) }
                }
                .buttonStyle(PillButtonStyle(solid: true))
                .disabled(!acceptedTerms || model.warpSetupBusy)
                if model.warpSetupBusy { ProgressView().controlSize(.small) }
            }
        }
        if let error = model.warpSetupError {
            Text(error).foregroundStyle(Palette.danger).textSelection(.enabled)
        }
    }

    /// One sentence with underlined links, so it wraps as a sentence on an iPhone.
    private static let terms: AttributedString = {
        func link(_ text: String, _ url: String) -> AttributedString {
            var part = AttributedString(text)
            part.link = URL(string: url)
            part.underlineStyle = .single
            return part
        }
        return AttributedString("I accept Cloudflare's ")
            + link("Terms", "https://www.cloudflare.com/application/terms/")
            + AttributedString(" and ")
            + link("Privacy Policy", "https://www.cloudflare.com/application/privacypolicy/")
    }()

    private func step<Content: View>(_ number: Int, _ title: String, done: Bool,
                                     @ViewBuilder content: () -> Content) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Group {
                if done {
                    Image(systemName: "checkmark").foregroundStyle(Palette.onInk)
                } else {
                    Text("\(number)").foregroundStyle(Palette.ink)
                }
            }
            .font(.system(size: 12, weight: .semibold))
            .frame(width: 24, height: 24)
            .background(done ? Palette.ink : Palette.fill, in: .circle)
            .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 10) {
                Text(title).fontWeight(.semibold).foregroundStyle(Palette.ink).frame(minHeight: 24)
                    .padding(.bottom, -6)
                content()
            }
            .foregroundStyle(Palette.sub)
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
