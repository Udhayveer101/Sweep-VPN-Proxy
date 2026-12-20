import AppIntents
import SwiftUI
import WidgetKit

@main
struct SweepWidgets: WidgetBundle {
    var body: some Widget {
        SweepHomeWidget()
        if #available(iOS 18.0, *) { SweepControl() }
    }
}

struct VPNEntry: TimelineEntry {
    let date: Date
    let state: VPNSwitch.State
}

struct VPNTimeline: TimelineProvider {
    func placeholder(in context: Context) -> VPNEntry { VPNEntry(date: .now, state: .init()) }

    func getSnapshot(in context: Context, completion: @escaping @Sendable (VPNEntry) -> Void) {
        Task { completion(VPNEntry(date: .now, state: await VPNSwitch.state())) }
    }

    func getTimeline(in context: Context, completion: @escaping @Sendable (Timeline<VPNEntry>) -> Void) {
        Task {
            let state = await VPNSwitch.state()
            // The app and the button reload it; this catches a drop while neither
            // ran, and looks again soon if the tunnel is still on its way.
            // Not a tunnel healing itself: that would spend the reload budget.
            let moving = (state.phase == .connecting && state.since == nil) || state.phase == .disconnecting
            completion(Timeline(entries: [VPNEntry(date: .now, state: state)],
                                policy: .after(.now + (moving ? 10 : 15 * 60))))
        }
    }
}

struct SweepHomeWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: VPNSwitch.widgetKind, provider: VPNTimeline()) { entry in
            VPNWidgetView(state: entry.state)
                .containerBackground(.black, for: .widget)
                .environment(\.colorScheme, .dark)
        }
        .configurationDisplayName("Sweep VPN")
        .description("Connect or disconnect without opening the app.")
        // Extra large is offered on iPad only. No accessory families: they
        // cannot all hold the Connect button.
        .supportedFamilies([.systemSmall, .systemMedium, .systemLarge, .systemExtraLarge])
    }
}

/// Every size keeps the Connect button. Bigger ones add the connected time,
/// then the start time and route.
struct VPNWidgetView: View {
    @Environment(\.widgetFamily) private var family
    let state: VPNSwitch.State

    // `Midnight.good` and `Midnight.accent`; the widget does not link the package.
    private static let good = Color(red: 0.188, green: 0.82, blue: 0.345)
    private static let accent = Color(red: 0.039, green: 0.518, blue: 1)

    var body: some View {
        switch family {
        case .systemMedium: medium
        case .systemLarge: large
        case .systemExtraLarge: extraLarge
        default: small
        }
    }

    private var small: some View {
        VStack(alignment: .leading, spacing: 6) {
            glyph(30)
            Spacer(minLength: 0)
            title(.subheadline)
            button(.regular)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var medium: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 2) {
                    title(.subheadline)
                    if let since = state.since {
                        timer(since, size: 34)
                    } else {
                        note
                    }
                }
                Spacer(minLength: 8)
                glyph(34)
            }
            Spacer(minLength: 0)
            button(.regular)
        }
    }

    private var large: some View {
        // A large widget is ~300 pt tall on the smallest iPad and ~380 on a
        // big iPhone; take the roomier layout only where it fits.
        ViewThatFits(in: .vertical) {
            large(emblem: 104, time: 44, spacing: 14)
            large(emblem: 68, time: 32, spacing: 8)
        }
    }

    private func large(emblem: CGFloat, time: CGFloat, spacing: CGFloat) -> some View {
        VStack(spacing: spacing) {
            Spacer(minLength: 0)
            hero(emblem: emblem, time: time)
            Spacer(minLength: 0)
            details
            button(.large)
        }
    }

    private var extraLarge: some View {
        HStack(spacing: 24) {
            hero(emblem: 132, time: 52)
                .frame(maxWidth: .infinity)
            VStack(alignment: .leading, spacing: 14) {
                Text("Sweep VPN").font(.title2.weight(.semibold))
                Spacer(minLength: 0)
                details
                button(.large)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func hero(emblem: CGFloat, time: CGFloat) -> some View {
        VStack(spacing: 8) {
            ZStack {
                Circle().stroke(tint.opacity(state.phase == .off ? 0.3 : 0.9), lineWidth: 4)
                glyph(emblem * 0.42)
            }
            .frame(width: emblem, height: emblem)
            title(.title3)
            if let since = state.since {
                timer(since, size: time).multilineTextAlignment(.center)
            } else {
                note
            }
        }
    }

    private var details: some View {
        VStack(spacing: 8) {
            if let since = state.since {
                row("Connected since") {
                    Text(since, format: Calendar.current.isDateInToday(since)
                         ? .dateTime.hour().minute()
                         : .dateTime.weekday().hour().minute())
                }
            }
            row("Route") { Text("Cloudflare WARP") }
        }
        .padding(12)
        .background(.white.opacity(0.1), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private func row(_ label: String, @ViewBuilder value: () -> some View) -> some View {
        HStack {
            Text(label).foregroundStyle(.secondary)
            Spacer(minLength: 8)
            value()
        }
        .font(.footnote)
        .lineLimit(1).minimumScaleFactor(0.8)
    }

    private var tint: Color { state.phase == .on ? Self.good : .secondary }

    private func glyph(_ size: CGFloat) -> some View {
        Image(systemName: state.isOn ? "lock.shield.fill" : "shield.slash")
            .font(.system(size: size, weight: .medium))
            .foregroundStyle(tint)
            .widgetAccentable()
    }

    private func title(_ font: Font) -> some View {
        Text(words.title)
            .font(font.weight(.semibold))
            .lineLimit(1).minimumScaleFactor(0.75)
    }

    private var note: some View {
        Text(words.note)
            .font(.footnote)
            .foregroundStyle(.secondary)
            .lineLimit(2).minimumScaleFactor(0.8)
    }

    private var words: (title: String, note: String) {
        switch state.phase {
        case .on: ("Connected", "Your traffic is protected.")
        case .connecting: ("Connecting…", "This takes a few seconds.")
        case .disconnecting: ("Disconnecting…", "This takes a few seconds.")
        case .off: ("Not connected", "Your traffic is not protected.")
        }
    }

    private func timer(_ since: Date, size: CGFloat) -> some View {
        Text(since, style: .timer)
            .font(.system(size: size, weight: .light, design: .rounded))
            .monospacedDigit()
            .foregroundStyle(tint)
            .lineLimit(1).minimumScaleFactor(0.6)
    }

    private func button(_ size: ControlSize) -> some View {
        Button(intent: SetVPNIntent(!state.isOn)) {
            Text(state.isOn ? "Disconnect" : "Connect")
                .font(.subheadline.weight(.semibold))
                .frame(maxWidth: .infinity)
        }
        .buttonStyle(.borderedProminent)
        .buttonBorderShape(.capsule)
        .controlSize(size)
        .tint(state.isOn ? Color(white: 0.24) : Self.accent)
    }
}

@available(iOS 18.0, *)
struct SweepControl: ControlWidget {
    struct Provider: ControlValueProvider {
        var previewValue: Bool { false }
        func currentValue() async throws -> Bool { await VPNSwitch.isOn() }
    }

    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: VPNSwitch.controlKind, provider: Provider()) { on in
            ControlWidgetToggle("Sweep VPN", isOn: on, action: SetVPNIntent()) { isOn in
                Label(isOn ? "Connected" : "Off", systemImage: isOn ? "lock.shield.fill" : "shield.slash")
            }
            .tint(.green)
        }
        .displayName("Sweep VPN")
        .description("Connect or disconnect without opening the app.")
    }
}
