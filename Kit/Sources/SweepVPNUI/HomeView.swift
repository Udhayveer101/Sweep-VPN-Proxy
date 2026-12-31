import SwiftUI
#if os(iOS)
import UIKit
#endif
import SweepVPNCore

/// The home screen: the shield, what it means in words, and one button.
/// Everything else lives behind the gear.
public struct HomeView: View {
    @ObservedObject public var model: VPNViewModel

    public init(model: VPNViewModel) { self.model = model }

    public var body: some View {
        VStack(spacing: 0) {
            #if os(macOS)
            // The title and the gear are in the window's own toolbar.
            if model.availableUpdate != nil { UpdateBanner(model: model) }
            if let notice = model.updateNotice {
                Banner {
                    Text(notice).frame(maxWidth: .infinity, alignment: .leading)
                    Button("OK") { model.updateNotice = nil }
                }
            }
            #else
            header
            #endif
            if model.proxyOnly { ProxyHomePanel(model: model) } else { ServerHomePanel(model: model) }
        }
        .sweepPage()
        #if os(macOS)
        .toolbar {
            ToolbarItem(placement: .primaryAction) { settingsButton }
        }
        .toolbarBackground(Palette.page, for: .windowToolbar)
        #endif
        .sheet(item: $model.activeSheet) { sheet in
            Group {
            switch sheet {
            case .settings:     SettingsView(model: model)
            case .serverPicker: ServerPickerView(model: model)
            case .publicRelays: PublicRelayPickerView(model: model)
            case .setupGuide:   SetupGuideView(model: model)
            case .onboarding:   OnboardingView(model: model).interactiveDismissDisabled()
            case .connectionLog: ConnectionLogView(model: model)
            case .checkConnection: CheckConnectionView(session: { [model] in model.sessionSummary() })
            }
            }
            .sweepPage()
        }
    }

    private var settingsButton: some View {
        Button { model.activeSheet = .settings } label: {
            Image(systemName: "gearshape")
                #if os(iOS)
                .font(.system(size: 20))
                .frame(width: 44, height: 44).contentShape(.rect)
                #endif
        }
        .help("Settings")
        .accessibilityLabel("Settings")
    }

    #if os(iOS)
    private var header: some View {
        HStack {
            Text("Sweep VPN").fontWeight(.semibold)
            Spacer()
            settingsButton.buttonStyle(.plain)
        }
        .padding(.leading, 20).padding(.trailing, 10).padding(.top, 8)
    }
    #endif
}

/// Shield, status and controls, laid out the same way for every build. On the
/// Mac the button sits under the words; on a phone it is within thumb's reach.
struct HomeLayout<Extra: View, Controls: View, Links: View>: View {
    let phase: SweepShield.Phase
    let headline: String
    var live: String?
    let detail: String
    @ViewBuilder var extra: Extra
    @ViewBuilder var controls: Controls
    @ViewBuilder var links: Links

    #if os(macOS)
    private let shield: CGFloat = 154
    #else
    private let shield: CGFloat = 170
    #endif

    var body: some View {
        VStack(spacing: 0) {
            Spacer(minLength: 12).frame(maxHeight: 64)
            SweepShield(phase: phase, width: shield)
            VStack(spacing: 8) {
                Text(headline)
                    .font(.system(size: Metrics.title, weight: .semibold)).tracking(-0.4)
                if let live {
                    Text(live).font(.system(size: Metrics.body + 1)).monospacedDigit()
                }
                Text(detail)
                    .font(.system(size: Metrics.body < 17 ? 13 : 16)).lineSpacing(2)
                    .foregroundStyle(Palette.sub)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: 310)
            }
            .multilineTextAlignment(.center)
            .padding(.top, 34)
            // Tall enough for the longest usual text, so the button stays put
            // when the state changes.
            .frame(minHeight: 150, alignment: .top)
            extra
            #if os(macOS)
            controls.frame(width: 220).padding(.top, 4)
            Spacer(minLength: 12)
            #else
            Spacer(minLength: 12)
            controls.frame(maxWidth: 420)
            #endif
            HStack(spacing: 8) { links }
                .buttonStyle(TextButtonStyle())
                .padding(.top, 8)
        }
        .padding(.horizontal, 16).padding(.bottom, 12)
        .frame(maxWidth: .infinity)
    }
}

/// Home of the WARP build.
struct ProxyHomePanel: View {
    @ObservedObject var model: VPNViewModel
    @State private var session: SessionSummary?

    private var up: Bool { model.connectionEstablished }

    private var failed: Bool {
        #if os(macOS)
        model.gameState.isFailed || model.warpState.isFailed || model.systemProxyError != nil
        #else
        model.warpState.isFailed || model.systemProxyError != nil
        #endif
    }

    private var phase: SweepShield.Phase {
        if !model.warpRegistered { return .off }
        if up { return .on }
        if model.connectionActive { return .connecting }
        return failed ? .failed : .off
    }

    private var headline: String {
        if !model.warpRegistered { return "Not set up yet" }
        switch phase {
        case .on: return "Connected"
        case .connecting: return "Connecting"
        case .failed: return "Could not connect"
        case .off: return "Not connected"
        }
    }

    /// The failure if there is one, otherwise what the current state means.
    private var detail: String {
        if !model.warpRegistered { return "Register this \(DeviceNoun.current) with Cloudflare WARP to begin. It is free." }
        #if os(macOS)
        if case .failed(let why) = model.gameState { return why }
        if let why = model.systemProxyError { return why }
        if !model.connectionIsGaming, case .failed(let why) = model.warpState { return why }
        if model.gameState == .starting { return "macOS will ask for Touch ID or your admin password." }
        if model.gameState == .running { return "Protects this Mac's internet (IPv4), games included. Your local network stays direct." }
        if model.systemProxyEnabled { return "Apps that use the system proxy go through WARP." }
        if model.connectionActive { return "Starting WARP." }
        #else
        if case .failed(let why) = model.warpState { return why }
        if let why = model.systemProxyError { return why }
        if up { return "Everything on this \(DeviceNoun.current) goes through WARP, held steady for games." }
        if model.connectionActive { return "Starting WARP." }
        #endif
        return "Your traffic uses this network directly."
    }

    private var buttonTitle: String {
        switch phase {
        case .on: return "Disconnect"
        case .connecting: return "Cancel"
        case .failed: return "Try again"
        case .off: return "Connect"
        }
    }

    var body: some View {
        HomeLayout(phase: phase, headline: headline, live: up ? session?.line : nil, detail: detail) {
        } controls: {
            if model.warpRegistered {
                Button(buttonTitle) { model.toggleConnection() }
                    .buttonStyle(PillButtonStyle(solid: !model.connectionActive, size: .main))
                    .keyboardShortcut(.defaultAction)
            } else {
                Button("Set up") { model.activeSheet = .onboarding }
                    .buttonStyle(PillButtonStyle(solid: true, size: .main))
                    .keyboardShortcut(.defaultAction)
            }
        } links: {
            if phase == .failed {
                Button("Connection log") { model.activeSheet = .connectionLog }
            }
            if model.warpRegistered {
                Button("Check connection") { model.activeSheet = .checkConnection }
            }
        }
        .task(id: up) {
            while up, !Task.isCancelled {
                session = model.sessionSummary()
                try? await Task.sleep(for: .seconds(5))
            }
            session = nil
        }
    }
}

/// Home of a build that has its own servers.
struct ServerHomePanel: View {
    @ObservedObject var model: VPNViewModel

    private var presentation: Presentation { model.presentation }

    private var phase: SweepShield.Phase {
        if presentation.showsQuality { return .on }
        if presentation.tint == .danger { return .failed }
        // Cancel is offered for exactly as long as a connection is being made.
        return presentation.primaryAction == .cancel || presentation.primaryAction == .disconnect ? .connecting : .off
    }

    var body: some View {
        HomeLayout(phase: phase, headline: presentation.headline, live: quality, detail: presentation.detail) {
            VStack(spacing: 6) {
                if let route = model.routeDescription {
                    Text(route).noteStyle().accessibilityLabel("Route in use: \(route)")
                }
                Text(security).noteStyle()
                // Auto-mode fell back to another transport. Said here so a
                // switch reads as the app working, not the connection breaking.
                if let note = model.protocolSwitchNote { Text(note).noteStyle() }
                if let error = model.lastError { errorRow(error) }
            }
            .multilineTextAlignment(.center)
            .padding(.bottom, 14)
        } controls: {
            Button(presentation.primaryActionTitle) { model.perform(presentation.primaryAction) }
                .buttonStyle(PillButtonStyle(solid: ![.cancel, .disconnect].contains(presentation.primaryAction), size: .main))
                // `isBusy` covers the whole connect, including a relay probe
                // that can run for tens of seconds. Cancel has to work then.
                .disabled(model.isBusy && presentation.primaryAction != .cancel)
        } links: {
            Button { model.activeSheet = .serverPicker } label: {
                HStack(spacing: 6) {
                    Text(serverTitle)
                    Image(systemName: "chevron.right").font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(Palette.sub)
                }
            }
            .accessibilityLabel("Server: \(serverTitle). Double tap to change.")
        }
    }

    private var quality: String? {
        guard presentation.showsQuality, let quality = model.quality else { return nil }
        return "\(quality.rawValue.capitalized) connection"
    }

    /// With no signed bundle there is nothing to pick from, but the list still
    /// has to be reachable: its empty state is where the explanation lives.
    private var serverTitle: String {
        if model.servers.isEmpty { return "No servers configured" }
        return model.isAutomaticSelected ? "Automatic" : (model.serverName ?? "No server selected")
    }

    private var security: String {
        "Kill switch \(model.killSwitchArmed ? "on" : "off"), auto-connect \(model.onDemandArmed ? "on" : "off"), "
            + "post-quantum \(model.pqHybridActive ? "on" : "off")"
    }

    /// A failed Connect used to set `lastError` that nothing rendered, so the
    /// button looked inert. It names the attempt, so a stale reason is obvious.
    private func errorRow(_ error: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            VStack(alignment: .leading, spacing: 4) {
                Text(error).noteStyle(Palette.ink)
                if let failure = model.tunnelFailure {
                    Text((failure.rung.map { "Tried \($0) at " } ?? "At ")
                         + failure.at.formatted(date: .omitted, time: .standard)).noteStyle()
                    Button("Connection log") { model.activeSheet = .connectionLog }
                        .buttonStyle(.plain).font(.system(size: Metrics.note, weight: .semibold))
                }
            }
            .multilineTextAlignment(.leading)
            Spacer(minLength: 0)
            Button { model.lastError = nil } label: { Image(systemName: "xmark").foregroundStyle(Palette.sub) }
                .buttonStyle(.plain).accessibilityLabel("Dismiss error")
        }
        .padding(12)
        .frame(maxWidth: 420)
        .sweepCard()
    }
}

/// "Mac", "iPhone" or "iPad", for copy that names the device being routed.
enum DeviceNoun {
    @MainActor static var current: String {
        #if os(macOS)
        return "Mac"
        #else
        return UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone"
        #endif
    }
}

/// A line at the top of the window that needs an answer.
struct Banner<Content: View>: View {
    @ViewBuilder var content: Content

    var body: some View {
        HStack(spacing: 8) { content }
            .buttonStyle(PillButtonStyle())
            .padding(.leading, 16).padding(.trailing, 10).padding(.vertical, 10)
            .sweepCard()
            .padding(.horizontal, 16).padding(.bottom, 8)
    }
}

#if os(macOS)
/// The reminder half of the updater: quiet until a newer release exists, then
/// one line with the only two answers there are.
struct UpdateBanner: View {
    @ObservedObject var model: VPNViewModel

    var body: some View {
        Banner {
            VStack(alignment: .leading, spacing: 2) {
                Text("Version \(model.availableUpdate?.version ?? "") is available").fontWeight(.medium)
                UpdateProgress(state: model.updateState)
            }
            Spacer(minLength: 0)
            Button("Later") { model.snoozeUpdate() }
            Button("Update") { model.installUpdate() }
                .buttonStyle(PillButtonStyle(solid: true))
                .disabled(model.updateState == .downloading || model.updateState == .installing)
        }
    }
}

/// What the updater is doing, in the banner and in Settings.
struct UpdateProgress: View {
    let state: VPNViewModel.UpdateState

    var body: some View {
        switch state {
        case .idle: EmptyView()
        case .checking: Text("Checking.").noteStyle()
        case .downloading: Text("Downloading and verifying.").noteStyle()
        case .installing: Text("Installing. Sweep VPN will restart.").noteStyle()
        case .failed(let why): Text(why).noteStyle(Palette.danger)
        }
    }
}
#endif
