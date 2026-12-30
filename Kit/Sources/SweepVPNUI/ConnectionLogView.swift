import SwiftUI
import SweepVPNCore

/// The live connection journal.
///
/// # Why this is not the old error log
///
/// The previous version rendered `model.tunnelFailure` and nothing else, which
/// meant it could only ever describe a connect that had already *failed*. The
/// two cases that actually needed reading were invisible: a connect still in
/// progress, and a connect stuck in "connecting" forever — neither produces a
/// failure record, so both showed "No failed connection recorded".
///
/// This reads the shared journal instead. Both processes write to it, it
/// survives the extension exiting, it is grouped into runs with elapsed times,
/// and it can be opened at any moment — including while a connect is hanging,
/// which is the whole point.
struct ConnectionLogView: View {
    @ObservedObject var model: VPNViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var minimumLevel: LogEntry.Level = .debug
    @State private var follow = true

    private static let levelOrder: [LogEntry.Level] = [.debug, .info, .warn, .error]

    private var visible: [LogEntry] {
        let floor = Self.levelOrder.firstIndex(of: minimumLevel) ?? 0
        return model.logEntries.filter {
            (Self.levelOrder.firstIndex(of: $0.level) ?? 0) >= floor
        }
    }

    /// Newest run first, but the lines inside a run stay oldest-first — reading
    /// a run top to bottom follows the connect in the order it happened, and the
    /// last line is where it stopped.
    private var runs: [(run: String, entries: [LogEntry])] {
        var order: [String] = []
        var grouped: [String: [LogEntry]] = [:]
        for entry in visible {
            if grouped[entry.run] == nil { order.append(entry.run) }
            grouped[entry.run, default: []].append(entry)
        }
        return order.reversed().map { ($0, grouped[$0] ?? []) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            SheetHeader(title: "Connection log") { dismiss() } actions: {
                Button("Copy") { model.copyLog() }
                Button("Clear") { model.clearLog() }
            }
            if let failure = model.tunnelFailure { summary(failure) }
            controls
            if visible.isEmpty {
                EmptyNote(title: "Nothing recorded yet",
                          detail: "Press Connect and this fills in step by step.") {}
            } else {
                journal
            }
            footer
        }
        #if os(macOS)
        .frame(minWidth: 560, minHeight: 520)
        #endif
        .onAppear { model.startWatchingLog() }
        .onDisappear { model.stopWatchingLog() }
    }

    /// The last recorded failure, kept above the journal. The journal says where
    /// a connect stopped; this says what the extension called it.
    private func summary(_ failure: TunnelFailure) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(failure.detail.isEmpty ? failure.kind : failure.detail).fontWeight(.medium)
            Text([failure.rung.map { "Tried \($0)" },
                  failure.at.formatted(date: .abbreviated, time: .standard)]
                    .compactMap { $0 }.joined(separator: ", ")).noteStyle()
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .sweepCard()
        .padding(.horizontal, 16).padding(.bottom, 12)
    }

    private var controls: some View {
        HStack(spacing: 16) {
            Picker("Level", selection: $minimumLevel) {
                Text("All").tag(LogEntry.Level.debug)
                Text("Info").tag(LogEntry.Level.info)
                Text("Warnings").tag(LogEntry.Level.warn)
                Text("Errors").tag(LogEntry.Level.error)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(maxWidth: 320)
            #if os(macOS)
            Spacer()
            Toggle("Follow", isOn: $follow).toggleStyle(SweepSwitchStyle()).fixedSize()
            #endif
        }
        .padding(.horizontal, 16).padding(.bottom, 12)
    }

    private var journal: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(runs, id: \.run) { group in
                        runHeader(group.run, entries: group.entries)
                        ForEach(group.entries) { row($0) }
                    }
                    // Anchor for follow-mode. The newest run is at the top, so
                    // following means scrolling *there*, not to the bottom.
                    Color.clear.frame(height: 1).id("top")
                }
                .padding(.bottom, 12)
            }
            .sweepCard()
            .clipShape(.rect(cornerRadius: Metrics.radius, style: .continuous))
            .padding(.horizontal, 16)
            .onChange(of: model.logEntries.count) {
                guard follow else { return }
                withAnimation { proxy.scrollTo("top", anchor: .top) }
            }
        }
    }

    /// One connect attempt, with how long it ran and how it ended.
    private func runHeader(_ run: String, entries: [LogEntry]) -> some View {
        let duration = entries.compactMap(\.elapsedMs).max()
        let failed = entries.contains { $0.level == .error }
        return HStack(spacing: 8) {
            Text(entries.first?.at.formatted(date: .omitted, time: .standard) ?? "Run \(run)")
                .font(.system(size: Metrics.body, weight: .semibold)).monospacedDigit()
            if failed { Text("Failed").foregroundStyle(Palette.danger) }
            Spacer()
            Text([duration.map { String(format: "%.1f s", Double($0) / 1000) }, "\(entries.count) steps"]
                .compactMap { $0 }.joined(separator: ", ")).foregroundStyle(Palette.sub).monospacedDigit()
        }
        .font(.system(size: Metrics.note))
        .padding(.horizontal, 16).padding(.top, 18).padding(.bottom, 6)
        .accessibilityElement(children: .combine)
    }

    /// One step. The elapsed column is the reason this reads like a build log:
    /// the gap between two lines is where the time actually went.
    private func row(_ entry: LogEntry) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(entry.elapsedMs.map { String(format: "+%.2fs", Double($0) / 1000) } ?? "")
                .frame(width: 64, alignment: .trailing)
                .foregroundStyle(Palette.sub)
            VStack(alignment: .leading, spacing: 1) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(entry.kind).foregroundStyle(tint(entry.level))
                    Text("\(entry.process)/\(entry.phase)").foregroundStyle(Palette.sub)
                }
                if !entry.detail.isEmpty {
                    Text(entry.detail).textSelection(.enabled)
                }
            }
            Spacer(minLength: 0)
        }
        .font(.system(size: Metrics.note, design: .monospaced))
        .padding(.horizontal, 16).padding(.vertical, 3)
    }

    private func tint(_ level: LogEntry.Level) -> Color {
        switch level {
        case .debug: return Palette.sub
        case .info:  return Palette.ink
        case .warn:  return Palette.warning
        case .error: return Palette.danger
        }
    }

    /// Says plainly that the log is safe to hand over, because the first thing
    /// anyone does with a log is paste it somewhere.
    private var footer: some View {
        HStack {
            Text("Addresses and hostnames are never written here.")
            Spacer()
            Text("\(visible.count) of \(model.logEntries.count) lines").monospacedDigit()
        }
        .noteStyle()
        .padding(.horizontal, 20).padding(.vertical, 12)
    }
}
