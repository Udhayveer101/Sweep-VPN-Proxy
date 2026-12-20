import SwiftUI
import SweepVPNCore
import SweepVPNKit

/// Settings, deliberately off the home screen.
public struct SettingsView: View {
    @ObservedObject var model: VPNViewModel
    @Environment(\.dismiss) private var dismiss
    #if os(iOS)
    @State private var showsAdvanced = false
    #endif

    public init(model: VPNViewModel) { self.model = model }

    public var body: some View {
        NavigationStack {
            Form {
                #if os(macOS)
                MacSettingsSection(model: model, showsConnectionToggles: model.proxyOnly)
                #else
                if model.proxyOnly {
                    Section("General") {
                        Toggle(isOn: $model.connectOnOpenEnabled) {
                            Text("Connect on open")
                            Text("On: connects when you open Sweep. Off: waits for the power button.")
                        }
                    }
                }
                #endif
                Section("Help") {
                    Button("Set up again") { model.activeSheet = .onboarding }
                    Button("Connection log") { model.activeSheet = .connectionLog }
                    Text("The connection log contains no IP addresses, domains or DNS names.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                #if os(macOS)
                Section("Updates") {
                    LabeledContent("Version", value: model.appVersion)
                    if let update = model.availableUpdate {
                        Text("Version \(update.version) is available.")
                        HStack {
                            Button("Update now") { model.installUpdate() }
                                .disabled(model.updateState == .downloading || model.updateState == .installing)
                            Button("Later") { model.snoozeUpdate() }
                        }
                    } else {
                        Button("Check for updates") { model.checkForUpdates(force: true) }
                            .disabled(model.updateState == .checking)
                    }
                    switch model.updateState {
                    case .checking:
                        Text("Checking…").font(.footnote).foregroundStyle(.secondary)
                    case .downloading:
                        // The download is verified against the checksum the
                        // release publishes before the disk image is opened.
                        Text("Downloading and verifying…").font(.footnote).foregroundStyle(.secondary)
                    case .installing:
                        Text("Installing. Sweep VPN will restart…").font(.footnote).foregroundStyle(.secondary)
                    case .failed(let why):
                        Text(why).font(.footnote).foregroundStyle(Midnight.danger)
                    case .idle:
                        EmptyView()
                    }
                }
                #endif
                #if os(iOS)
                Section {
                    DisclosureGroup("Advanced", isExpanded: $showsAdvanced) {
                        LabeledContent("Disguise name") {
                            TextField("example.com", text: Binding(
                                get: { model.options.warpSNI },
                                set: {
                                    var o = model.options
                                    o.warpSNI = $0.trimmingCharacters(in: .whitespaces)
                                    model.options = o
                                }))
                                .font(.system(.footnote, design: .monospaced))
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .multilineTextAlignment(.trailing)
                                .disabled(model.systemProxyEnabled)
                        }
                        Text("The website your connection appears to visit. Change only if connecting fails. Disconnect first.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
                #endif
            }
            .formStyle(.grouped)
            #if os(macOS)
            // A grouped form on macOS lays labels out in a leading column; the
            // extra width keeps the longer ones from clipping in the settings
            // window, and the padding keeps body text off the edge.
            .padding(.horizontal, 8)
            .frame(minWidth: 420, minHeight: 430)
            #endif
            .navigationTitle("Settings")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } } }
        }
    }
}

/// Server list. Row 1 is Automatic (connect to whatever is fastest right now),
/// row 2 is the fastest server pinned so it is always one tap away, and the rest
/// are ordered fastest → slowest from live measurements.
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
            header
            Divider()
            if model.servers.isEmpty {
                emptyState
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(visibleEntries) { entry in
                            row(for: entry)
                                .padding(.horizontal, 16).padding(.vertical, 10)
                            Divider().padding(.leading, 16)
                        }
                        footer
                    }
                }
            }
        }
        .frame(minWidth: 320)
    }

    /// An empty list here is not a loading glitch: Sweep will only ever offer
    /// servers that came out of a signature-verified bundle, so "empty" means
    /// "no bundle yet" and has to say so.
    private var emptyState: some View {
        VStack(spacing: 12) {
            Image(systemName: "server.rack")
                .font(.system(size: 34)).foregroundStyle(.secondary)
            Text("No servers yet").font(.headline)
            Text("Sweep only connects to servers from a configuration bundle signed with your own key. Nothing has been signed into this build yet.")
                .font(.caption).foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button("How to finish setup") { model.activeSheet = .setupGuide }
                .buttonStyle(.borderedProminent)
            Button("Browse public relays") { model.activeSheet = .publicRelays }
                .buttonStyle(.bordered)
            Text("Public relays are volunteer-run and can log you. They are a way around a "
                 + "blocked site, not a substitute for a server of your own.")
                .font(.caption2).foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    /// The rows themselves, without the scroll container, so they can be
    /// rendered and inspected off-screen as well as scrolled in the app.
    var content: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(visibleEntries) { entry in
                row(for: entry)
                    .padding(.horizontal, 16).padding(.vertical, 10)
                Divider().padding(.leading, 16)
            }
            footer
        }
    }

    private var header: some View {
        HStack(spacing: 12) {
            Text("Server").font(.headline)
            Spacer()
            TextField("Search", text: $search)
                .textFieldStyle(.roundedBorder)
                .frame(maxWidth: 160)
            Button("Done") { dismiss() }
        }
        .padding(16)
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Speeds are measured from this network. The list re-orders itself as measurements arrive, and again whenever you change network.")
                .font(.caption).foregroundStyle(.secondary)
            Toggle("Show servers that need an operator account",
                   isOn: Binding(get: { model.showAccountOnlyServers },
                                 set: { model.setShowAccountOnlyServers($0) }))
                .font(.callout)
            Text("Imported public relay lists are measurable but only carry traffic once this device's key is registered with that operator.")
                .font(.caption).foregroundStyle(.secondary)
            Divider()
            Button {
                model.activeSheet = .publicRelays
            } label: {
                Label("Browse public relays (VPN Gate)", systemImage: "antenna.radiowaves.left.and.right")
            }
            .buttonStyle(.bordered)
        }
        .padding(16)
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
                    Image(systemName: "bolt.badge.automatic.fill").foregroundStyle(.tint)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Automatic").font(.body.weight(.semibold))
                        Text(fastest.map { "Fastest right now — \($0.name)" } ?? "No server measured yet")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if model.isAutomaticSelected { Image(systemName: "checkmark") }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

        case .fastest(let server, let probe):
            serverRow(server, probe, badge: "Fastest")

        case .server(let server, let probe):
            serverRow(server, probe, badge: nil)
        }
    }

    private func serverRow(_ server: Server, _ probe: ServerProbe?, badge: String?) -> some View {
        Button {
            model.select(server: server)
            dismiss()
        } label: {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(server.name).lineLimit(1)
                        if let badge {
                            Text(badge)
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(.tint.opacity(0.15), in: Capsule())
                        }
                        if server.requiresAccount {
                            Image(systemName: "person.badge.key")
                                .font(.caption2).foregroundStyle(.secondary)
                                .accessibilityLabel("needs an operator account")
                        }
                    }
                    HStack(spacing: 6) {
                        Text(server.countryCode)
                        if let provider = server.provider { Text("· \(provider)").lineLimit(1) }
                    }
                    .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                latency(probe)
                if model.selectedServerID == server.id { Image(systemName: "checkmark") }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(accessibilityText(server, probe, badge: badge))
    }

    @ViewBuilder
    private func latency(_ probe: ServerProbe?) -> some View {
        if let probe, probe.rttMs.isFinite {
            Text("\(Int(probe.rttMs)) ms")
                .font(.caption.monospacedDigit())
                .foregroundStyle(Presentation.Quality
                    .from(rttMs: probe.rttMs, lossFraction: probe.lossFraction).tint)
        } else {
            Text("—").font(.caption).foregroundStyle(.tertiary)
        }
    }

    private func accessibilityText(_ server: Server, _ probe: ServerProbe?, badge: String?) -> String {
        var parts = [server.name]
        if badge != nil { parts.append("fastest server") }
        if let probe, probe.rttMs.isFinite { parts.append("\(Int(probe.rttMs)) milliseconds") }
        if server.requiresAccount { parts.append("needs an operator account") }
        return parts.joined(separator: ", ")
    }
}
