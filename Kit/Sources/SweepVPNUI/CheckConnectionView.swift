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

    /// "Connected for … · … used", or nil when not connected.
    private let session: @MainActor () -> String?
    @State private var sessionText: String?

    @MainActor init(model: CheckConnectionModel? = nil,
                    session: @escaping @MainActor () -> String? = { nil }) {
        self.session = session
        _sessionText = State(initialValue: session())
        _model = StateObject(wrappedValue: model ?? CheckConnectionModel())
    }

    var body: some View {
        VStack(spacing: 20) {
            HStack {
                Text("Check connection").font(.headline)
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.cancelAction)
            }
            protection
            if let sessionText {
                Text(sessionText).font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            VStack(spacing: 14) {
                HStack(spacing: 12) {
                    figure("Download", downValue, busy: model.speed == .downloading)
                    figure("Upload", upValue, busy: uploading)
                }
                if case .done(_, _, let label) = model.speed {
                    Text(label).font(.callout).multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Button { model.testSpeed() } label: {
                    Text(buttonTitle).frame(maxWidth: 220, minHeight: 32)
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.testing)
                Text((model.expensive ? "You are on mobile data or a hotspot. " : "")
                     + "A test uses up to 35 MB of data and can make a running game stutter.")
                    .font(.caption).foregroundStyle(model.expensive ? Midnight.warning : .secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(16)
            .midnightCard(radius: 14)
            Spacer(minLength: 0)
        }
        .padding(24)
        #if os(macOS)
        .frame(minWidth: 380, minHeight: 430)
        #endif
        .onAppear { model.open() }
        .onDisappear { model.close() }
        .task {
            while !Task.isCancelled {
                sessionText = session()
                try? await Task.sleep(for: .seconds(5))
            }
        }
    }

    private var protection: some View {
        let symbol: String, color: Color, title: String, detail: String
        switch model.phase {
        case .checking:
            (symbol, color, title, detail) = ("shield", .secondary, "Checking…", " ")
        case .unknown:
            (symbol, color, title, detail) = ("questionmark.circle", Midnight.warning, "Couldn't check",
                                              "Check your internet, then open this again.")
        case .known(let trace):
            let country = trace.country.flatMap { Locale.current.localizedString(forRegionCode: $0) }
            let seen = country.map { "Websites see you in \($0)." } ?? "Country unknown."
            (symbol, color, title, detail) = trace.warp
                ? ("lock.shield.fill", Midnight.good, "Protected by WARP", "Your IPv4 traffic goes through WARP. \(seen)")
                : ("shield.slash", Midnight.warning, "Not protected", "Traffic is not going through WARP. \(seen)")
        }
        return VStack(spacing: 8) {
            Image(systemName: symbol).font(.system(size: 40, weight: .medium)).foregroundStyle(color)
            Text(title).font(.title2.weight(.semibold))
            Text(detail).font(.callout).foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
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

    private var buttonTitle: String {
        if model.testing { return "Testing…" }
        return model.speed == .idle ? "Test speed" : "Test again"
    }

    private func figure(_ title: String, _ mbps: Double?, busy: Bool) -> some View {
        VStack(spacing: 2) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(mbps.map { $0.formatted(.number.precision(.fractionLength($0 < 10 ? 1 : 0))) }
                 ?? (busy ? "…" : "–"))
                .font(.system(size: 30, weight: .semibold).monospacedDigit())
            Text("Mbps").font(.caption).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }
}
