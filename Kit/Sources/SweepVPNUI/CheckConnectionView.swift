import SwiftUI
import Network

@MainActor
final class CheckConnectionModel: ObservableObject {
    enum Phase: Equatable { case checking, known(ConnectionCheck.Trace), unknown }
    enum Speed: Equatable {
        case idle, downloading, uploading(down: Double?)
        case done(down: Double?, up: Double?, label: String)
    }

    @Published var phase: Phase = .checking
    @Published var speed: Speed = .idle
    @Published var expensive = false

    private let check: ConnectionCheck
    private var task: Task<Void, Never>?
    private let monitor = NWPathMonitor()

    init(check: ConnectionCheck = ConnectionCheck()) { self.check = check }

    func open() {
        monitor.pathUpdateHandler = { [weak self] path in
            let expensive = path.isExpensive
            Task { @MainActor in self?.expensive = expensive }
        }
        monitor.start(queue: .global(qos: .utility))
        task = Task {
            let trace = await check.trace()
            guard !Task.isCancelled else { return }
            phase = trace.map(Phase.known) ?? .unknown
        }
    }

    /// Stops the transfer too: a test left running would keep a game stuttering.
    func close() {
        task?.cancel()
        monitor.cancel()
    }

    var testing: Bool {
        switch speed {
        case .downloading, .uploading: return true
        case .idle, .done: return false
        }
    }

    func testSpeed() {
        task?.cancel()
        speed = .downloading
        task = Task {
            let before = await check.trace()
            let down = await check.download()
            guard !Task.isCancelled else { return }
            speed = .uploading(down: down)
            let up = await check.upload()
            let after = await check.trace()
            guard !Task.isCancelled else { return }
            phase = after.map(Phase.known) ?? .unknown
            speed = .done(down: down, up: up,
                          label: down == nil && up == nil
                              ? "The speed test could not run. Check your internet and try again."
                              : ConnectionCheck.label(before: before, after: after))
        }
    }
}

struct CheckConnectionView: View {
    @StateObject private var model: CheckConnectionModel
    @Environment(\.dismiss) private var dismiss

    /// nil when not connected.
    private let session: @MainActor () -> SessionSummary?
    @State private var summary: SessionSummary?

    @MainActor init(model: CheckConnectionModel? = nil,
                    session: @escaping @MainActor () -> SessionSummary? = { nil }) {
        self.session = session
        _summary = State(initialValue: session())
        _model = StateObject(wrappedValue: model ?? CheckConnectionModel())
    }

    var body: some View {
        VStack(spacing: 0) {
            SheetHeader(title: "Check connection") { dismiss() }
            ScrollView { content }
        }
        #if os(macOS)
        .frame(minWidth: 420, idealWidth: 440, minHeight: 430, idealHeight: 500)
        #endif
        .onAppear { model.open() }
        .onDisappear { model.close() }
        .task {
            while !Task.isCancelled {
                summary = session()
                try? await Task.sleep(for: .seconds(5))
            }
        }
    }

    /// Everything under the header, without the scroll view, so it can be
    /// rendered off-screen.
    var content: some View {
        VStack(alignment: .leading, spacing: 24) {
            protection
            if let summary {
                RowGroup {
                    ValueRow(title: "Time connected", value: summary.time)
                    if let data = summary.data {
                        RowDivider()
                        ValueRow(title: "Data used", value: data)
                    }
                }
            }
            RowGroup(title: "Speed test",
                     note: (model.expensive ? "You are on mobile data or a hotspot. " : "")
                         + "A test uses up to 35 MB of data and can make a running game stutter.",
                     noteColor: model.expensive ? Palette.warning : Palette.sub) {
                VStack(alignment: .leading, spacing: 14) {
                    HStack(spacing: 12) {
                        figure("Download", downValue, busy: model.speed == .downloading)
                        figure("Upload", upValue, busy: uploading)
                    }
                    HStack(spacing: 12) {
                        Text(speedLabel).foregroundStyle(Palette.sub)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 0)
                        Button(model.speed == .idle ? "Test speed" : "Test again") { model.testSpeed() }
                            .buttonStyle(PillButtonStyle())
                            .disabled(model.testing)
                    }
                }
                .padding(16)
            }
        }
        .padding(.horizontal, Metrics.body < 17 ? 20 : 16).padding(.top, 8).padding(.bottom, 24)
    }

    private var protection: some View {
        let phase: SweepShield.Phase, title: String, detail: String
        switch model.phase {
        case .checking:
            (phase, title, detail) = (.connecting, "Checking", "Asking Cloudflare how it sees you.")
        case .unknown:
            (phase, title, detail) = (.failed, "Could not check", "Check your internet, then open this again.")
        case .known(let trace):
            let country = trace.country.flatMap { Locale.current.localizedString(forRegionCode: $0) }
            let seen = country.map { "Websites see you in \($0)." } ?? "Country unknown."
            (phase, title, detail) = trace.warp
                ? (.on, "Protected by WARP", "Your IPv4 traffic goes through WARP. \(seen)")
                : (.off, "Not protected", "Traffic is not going through WARP. \(seen)")
        }
        return HStack(spacing: 18) {
            SweepShield(phase: phase, width: Metrics.body < 17 ? 52 : 60)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.system(size: Metrics.body < 17 ? 20 : 24, weight: .semibold)).tracking(-0.3)
                Text(detail).foregroundStyle(Palette.sub).lineSpacing(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.horizontal, 4)
        .accessibilityElement(children: .combine)
    }

    private var uploading: Bool {
        if case .uploading = model.speed { return true }
        return false
    }

    private var downValue: Double? {
        switch model.speed {
        case .uploading(let down), .done(let down, _, _): return down
        case .idle, .downloading: return nil
        }
    }

    private var upValue: Double? {
        if case .done(_, let up, _) = model.speed { return up }
        return nil
    }

    private var speedLabel: String {
        switch model.speed {
        case .idle: return "Not measured yet"
        case .downloading: return "Testing download"
        case .uploading: return "Testing upload"
        case .done(_, _, let label): return label
        }
    }

    private func figure(_ title: String, _ mbps: Double?, busy: Bool) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).foregroundStyle(Palette.sub)
            HStack(alignment: .firstTextBaseline, spacing: 5) {
                Text(mbps.map { $0.formatted(.number.precision(.fractionLength($0 < 10 ? 1 : 0))) } ?? "–")
                    .font(.system(size: 34, weight: .semibold)).tracking(-0.5).monospacedDigit()
                    .foregroundStyle(mbps == nil ? Palette.off : Palette.ink)
                Text("Mbps").foregroundStyle(Palette.sub)
                if busy { ProgressView().controlSize(.small).padding(.leading, 4) }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title)
        .accessibilityValue(mbps.map { "\($0.formatted()) megabits per second" } ?? (busy ? "Testing" : "Not measured"))
    }
}
