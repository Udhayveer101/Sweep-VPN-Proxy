import SwiftUI
import SweepVPNCore

/// Browser for the VPN Gate public relay list: a few hundred volunteer-run
/// OpenVPN servers, measured from this device and ordered fastest first.
///
/// This screen deliberately looks different from `ServerPickerView`. The servers
/// in that one are peers whose keys the user holds; the ones here are strangers'
/// machines that terminate traffic in plaintext and often say outright that they
/// keep logs. The note at the top and the per-row disclosure are the point of the screen,
/// not decoration around it.
public struct PublicRelayPickerView: View {
    @ObservedObject var model: VPNViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var search = ""
    @State private var country: String?
    @State private var showingSource = false

    public init(model: VPNViewModel) { self.model = model }

    private var visible: [(Server, ServerProbe?)] {
        var rows = model.rankedRelays
        if let country { rows = rows.filter { $0.0.countryCode == country } }
        let needle = search.lowercased()
        if !needle.isEmpty {
            rows = rows.filter {
                $0.0.name.lowercased().contains(needle)
                    || $0.0.countryCode.lowercased().contains(needle)
                    || ($0.0.cityName?.lowercased().contains(needle) ?? false)
                    || $0.0.endpoints.first.map { "\($0.host)".contains(needle) } ?? false
            }
        }
        return rows
    }

    public var body: some View {
        VStack(spacing: 0) {
            SheetHeader(title: "Public relays") { dismiss() }
            trustNote
            controls
            if model.relays.isEmpty {
                EmptyNote(title: "No relay list yet",
                          detail: "Get the VPN Gate list to see what is available. If your network blocks vpngate.net, set a mirror first.") {
                    Button("Set a mirror") { showingSource = true }
                }
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(visible, id: \.0.id) { server, probe in
                            if server.id != visible.first?.0.id { RowDivider() }
                            row(server, probe)
                        }
                    }
                    .sweepCard()
                    .padding(.horizontal, 16)
                }
            }
            footer
        }
        #if os(macOS)
        .frame(minWidth: 440, minHeight: 520)
        #endif
        .task { model.loadCachedRelays() }
    }

    /// Stated once, plainly, before the user picks anything.
    private var trustNote: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Run by volunteers, not by you").fontWeight(.semibold)
            Text("Whoever runs a relay can see and log your traffic. Use one to reach a blocked site, not for privacy. Automatic never picks a relay.")
                .noteStyle()
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .sweepCard()
        .padding(.horizontal, 16).padding(.bottom, 12)
    }

    private var controls: some View {
        VStack(alignment: .leading, spacing: 10) {
            TextField("Search name, country or IP", text: $search).sweepField()
            HStack(spacing: 8) {
                Button(model.isRefreshingRelays ? "Getting list" : "Get list") {
                    Task { await model.refreshRelays() }
                }
                .disabled(model.isRefreshingRelays)
                Button(model.isProbingRelays ? "Measuring" : "Measure speed") {
                    Task { await model.probeRelays() }
                }
                .disabled(model.isProbingRelays || model.relays.isEmpty)
                Spacer(minLength: 0)
                if !model.relayCountries.isEmpty {
                    Picker("Country", selection: $country) {
                        Text("All").tag(String?.none)
                        ForEach(model.relayCountries, id: \.self) { code in
                            Text(code).tag(String?.some(code))
                        }
                    }
                    .labelsHidden()
                    .frame(maxWidth: 110)
                }
            }
            .buttonStyle(PillButtonStyle())
            if let status = model.relayStatus { Text(status).noteStyle() }
        }
        .padding(.horizontal, 16).padding(.bottom, 12)
    }

    private func row(_ server: Server, _ probe: ServerProbe?) -> some View {
        Button {
            model.select(server: server)
            dismiss()
        } label: {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(server.countryCode).fontWeight(.semibold)
                        Text(server.name).lineLimit(1)
                    }
                    // The log policy is the operator's own claim, shown as a claim.
                    Text([server.endpoints.first.map { "\($0.host)" }, server.endpoints.first?.rung.shortName,
                          server.logPolicy.flatMap { $0.isEmpty ? nil : "logs: \($0)" }]
                        .compactMap { $0 }.joined(separator: ", "))
                        .noteStyle().lineLimit(1)
                }
                Spacer()
                latency(probe)
                if model.selectedServerID == server.id { SelectedMark() }
            }
            .groupRow().contentShape(.rect)
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private func latency(_ probe: ServerProbe?) -> some View {
        if let probe, probe.lossFraction < 1, probe.rttMs.isFinite {
            Text("\(Int(probe.rttMs)) ms").monospacedDigit()
                .foregroundStyle(probe.rttMs < 120 ? Palette.good : (probe.rttMs < 300 ? Palette.ink : Palette.sub))
        } else {
            // Measured without an answer is not the same as not measured yet.
            Text(probe == nil ? "Not measured" : "No answer").noteStyle()
        }
    }

    private var footer: some View {
        HStack {
            Text(model.relaysFetchedAt.map { "List from \($0.formatted(date: .abbreviated, time: .shortened))" }
                 ?? "No list saved").noteStyle()
            Spacer()
            Button("Mirror") { showingSource = true }.buttonStyle(TextButtonStyle())
                .popover(isPresented: $showingSource) { sourceEditor }
        }
        .padding(.leading, 20).padding(.trailing, 8).padding(.vertical, 4)
    }

    private var sourceEditor: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Relay list source").fontWeight(.semibold)
            Text("Some providers block vpngate.net. Enter the address of a copy you control, such as a Cloudflare Worker that returns the same CSV, and Sweep tries it first.")
                .noteStyle()
            TextField("https://", text: $model.relaySourceURL).sweepField()
            #if os(macOS)
            Text("Relay Worker").fontWeight(.semibold).padding(.top, 10)
            Text("Your own Worker can also carry the relay's traffic inside HTTPS, which gets through networks that block OpenVPN. Run Tools/worker-tunnel/deploy.sh and paste what it prints.")
                .noteStyle()
            TextField("https://sweep-relay-mirror.example.workers.dev", text: $model.workerURLText).sweepField()
            SecureField("Token", text: $model.workerToken).sweepField()
            #endif
            HStack {
                Spacer()
                Button("Get list") {
                    #if os(macOS)
                    model.saveWorkerSettings()
                    #endif
                    showingSource = false
                    Task { await model.refreshRelays() }
                }
                .buttonStyle(PillButtonStyle(solid: true))
                .keyboardShortcut(.defaultAction)
            }
            .padding(.top, 6)
        }
        .padding(16)
        .frame(width: 340)
        .sweepPage()
        #if os(macOS)
        .onAppear { model.loadWorkerSettings() }
        #endif
    }
}
