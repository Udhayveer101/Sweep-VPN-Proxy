import SwiftUI
import SweepVPNCore
import SweepVPNKit

/// Settings, deliberately off the home screen.
public struct SettingsView: View {
    @ObservedObject var model: VPNViewModel
    @Environment(\.dismiss) private var dismiss

    public init(model: VPNViewModel) { self.model = model }

    public var body: some View {
        VStack(spacing: 0) {
            SheetHeader(title: "Settings") { dismiss() }
            ScrollView { content }
        }
        #if os(macOS)
        .frame(minWidth: 420, idealWidth: 440, minHeight: 430, idealHeight: 560)
        #endif
    }

    /// Everything under the header, without the scroll view, so it can be
    /// rendered off-screen.
    var content: some View {
        VStack(alignment: .leading, spacing: 24) {
            #if os(macOS)
            MacSettingsSection(model: model, showsConnectionToggles: model.proxyOnly)
            #else
            if model.proxyOnly {
                RowGroup(title: "General") {
                    SwitchRow(title: "Connect when Sweep opens", isOn: $model.connectOnOpenEnabled)
                }
            }
            #endif
            RowGroup(title: "Help", note: "The connection log contains no IP addresses, domains or DNS names.") {
                LinkRow(title: "Set up again") { model.activeSheet = .onboarding }
                RowDivider()
                LinkRow(title: "Connection log") { model.activeSheet = .connectionLog }
            }
            #if os(macOS)
            updates
            #else
            RowGroup(title: "Advanced",
                     note: "The website your connection appears to visit. Change it only if connecting fails, and disconnect first.") {
                HStack(spacing: 12) {
                    Text("Disguise name")
                    TextField("example.com", text: Binding(
                        get: { model.options.warpSNI },
                        set: {
                            var o = model.options
                            o.warpSNI = $0.trimmingCharacters(in: .whitespaces)
                            model.options = o
                        }))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .multilineTextAlignment(.trailing)
                        .foregroundStyle(Palette.sub)
                        .disabled(model.systemProxyEnabled)
                        .accessibilityLabel("Disguise name")
                }
                .groupRow()
            }
            #endif
        }
        .padding(.horizontal, Metrics.body < 17 ? 20 : 16).padding(.top, 4).padding(.bottom, 24)
    }

    #if os(macOS)
    private var updates: some View {
        RowGroup(title: "Updates") {
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Version \(model.appVersion)")
                    if let update = model.availableUpdate {
                        Text("Version \(update.version) is available.").noteStyle()
                    }
                    // A download is verified against the checksum the release
                    // publishes before the disk image is opened.
                    UpdateProgress(state: model.updateState)
                }
                Spacer(minLength: 12)
                if model.availableUpdate != nil {
                    Button("Later") { model.snoozeUpdate() }
                    Button("Update") { model.installUpdate() }
                        .buttonStyle(PillButtonStyle(solid: true))
                        .disabled(model.updateState == .downloading || model.updateState == .installing)
                } else {
                    Button("Check for updates") { model.checkForUpdates(force: true) }
                        .disabled(model.updateState == .checking)
                }
            }
            .buttonStyle(PillButtonStyle())
            .groupRow()
        }
    }
    #endif
}

/// Server list. Row 1 is Automatic (connect to whatever is fastest right now),
/// row 2 is the fastest server pinned so it is always one tap away, and the rest
/// are ordered fastest → slowest from live measurements.
///
/// Built on a lazy stack rather than `List` so it renders identically inside the
/// macOS menu-bar popover and stays cheap with a few hundred servers.
public struct ServerPickerView: View {
    @ObservedObject var model: VPNViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var search = ""

    public init(model: VPNViewModel) { self.model = model }

    private var visibleEntries: [ServerListEntry] {
        guard !search.isEmpty else { return model.listEntries }
        let needle = search.lowercased()
        return model.listEntries.filter { entry in
            switch entry {
            case .automatic: return true
            case .fastest(let s, _), .server(let s, _):
                return s.name.lowercased().contains(needle)
                    || s.countryCode.lowercased().contains(needle)
                    || (s.cityName?.lowercased().contains(needle) ?? false)
            }
        }
    }

    public var body: some View {
        VStack(spacing: 0) {
            SheetHeader(title: "Servers") { dismiss() }
            if model.servers.isEmpty {
                emptyState
            } else {
                TextField("Search", text: $search).sweepField()
                    .padding(.horizontal, 16).padding(.bottom, 14)
                ScrollView { content }
            }
        }
        #if os(macOS)
        .frame(minWidth: 420, minHeight: 480)
        #endif
    }

    /// An empty list here is not a loading glitch: Sweep will only ever offer
    /// servers that came out of a signature-verified bundle, so "empty" means
    /// "no bundle yet" and has to say so.
    private var emptyState: some View {
        EmptyNote(title: "No servers yet",
                  detail: "Sweep only connects to servers from a configuration signed with your own key. This build has none yet.") {
            Button("How to finish setup") { model.activeSheet = .setupGuide }
                .buttonStyle(PillButtonStyle(solid: true))
            Button("Browse public relays") { model.activeSheet = .publicRelays }
            Text("Public relays are run by volunteers and can log you. They get around a blocked site; they do not replace a server of your own.")
                .noteStyle().frame(maxWidth: 320).padding(.top, 4)
        }
    }

    /// The rows themselves, without the scroll container, so they can be
    /// rendered and inspected off-screen as well as scrolled in the app.
    var content: some View {
        VStack(alignment: .leading, spacing: 24) {
            LazyVStack(alignment: .leading, spacing: 0) {
                ForEach(visibleEntries) { entry in
                    if entry.id != visibleEntries.first?.id { RowDivider() }
                    row(for: entry)
                }
            }
            .sweepCard()
            RowGroup(note: "Speeds are measured from this network. The list sorts itself as results arrive.") {
                SwitchRow(title: "Show servers that need an operator account",
                          detail: "They carry traffic only after this device's key is registered with the operator.",
                          isOn: Binding(get: { model.showAccountOnlyServers },
                                        set: { model.setShowAccountOnlyServers($0) }))
                RowDivider()
                LinkRow(title: "Public relays") { model.activeSheet = .publicRelays }
            }
        }
        .padding(.horizontal, 16).padding(.bottom, 24)
    }

    @ViewBuilder
    private func row(for entry: ServerListEntry) -> some View {
        switch entry {
        case .automatic(let fastest):
            Button {
                model.selectAutomatic()
                dismiss()
            } label: {
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Automatic")
                        Text(fastest.map { "Fastest right now: \($0.name)" } ?? "No server measured yet").noteStyle()
                    }
                    Spacer()
                    if model.isAutomaticSelected { SelectedMark() }
                }
                .groupRow().contentShape(.rect)
            }
            .buttonStyle(.plain)

        case .fastest(let server, let probe):
            serverRow(server, probe, fastest: true)

        case .server(let server, let probe):
            serverRow(server, probe, fastest: false)
        }
    }

    private func serverRow(_ server: Server, _ probe: ServerProbe?, fastest: Bool) -> some View {
        Button {
            model.select(server: server)
            dismiss()
        } label: {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(server.name).lineLimit(1)
                    Text([fastest ? "Fastest" : nil, server.countryCode, server.provider,
                          server.requiresAccount ? "needs an operator account" : nil]
                        .compactMap { $0 }.joined(separator: ", ")).noteStyle()
                }
                Spacer()
                latency(probe)
                if model.selectedServerID == server.id { SelectedMark() }
            }
            .groupRow().contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(accessibilityText(server, probe, fastest: fastest))
    }

    @ViewBuilder
    private func latency(_ probe: ServerProbe?) -> some View {
        if let probe, probe.rttMs.isFinite {
            Text("\(Int(probe.rttMs)) ms").monospacedDigit()
                .foregroundStyle(Presentation.Quality
                    .from(rttMs: probe.rttMs, lossFraction: probe.lossFraction).tint)
        } else {
            Text("Not measured").noteStyle()
        }
    }

    private func accessibilityText(_ server: Server, _ probe: ServerProbe?, fastest: Bool) -> String {
        var parts = [server.name]
        if fastest { parts.append("fastest server") }
        if let probe, probe.rttMs.isFinite { parts.append("\(Int(probe.rttMs)) milliseconds") }
        if server.requiresAccount { parts.append("needs an operator account") }
        return parts.joined(separator: ", ")
    }
}

/// The tick on the chosen row of a list.
struct SelectedMark: View {
    var body: some View {
        Image(systemName: "checkmark").fontWeight(.semibold).accessibilityLabel("Selected")
    }
}
