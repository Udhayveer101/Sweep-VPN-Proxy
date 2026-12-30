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
                .containerBackground(Palette.widget, for: .widget)
        }
        .configurationDisplayName("Sweep VPN")
        .description("Connect or disconnect without opening the app.")
        // Extra large is offered on iPad only. No accessory families: they
        // cannot all hold the Connect button.
        .supportedFamilies([.systemSmall, .systemMedium, .systemLarge, .systemExtraLarge])
    }
}

/// Every size can connect and disconnect: the small one as a whole, the others
/// with a button. Bigger ones add the start time and route.
struct VPNWidgetView: View {
    @Environment(\.widgetFamily) private var family
    @Environment(\.widgetRenderingMode) private var mode
    let state: VPNSwitch.State

    var body: some View {
        Group {
            switch family {
            case .systemMedium: medium
            case .systemLarge: large
            case .systemExtraLarge: extraLarge
            default: small
            }
        }
        .foregroundStyle(Palette.ink)
    }

    private var small: some View {
        Button(intent: SetVPNIntent(!state.isOn)) {
            VStack(alignment: .leading, spacing: 2) {
                shield(48)
                Spacer(minLength: 0)
                title(17)
                if let since = state.since { timer(since, size: 13) }
                note(state.isOn ? "Tap to disconnect" : state.phase == .off ? "Tap to connect" : words.note)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }

    private var medium: some View {
        HStack(spacing: 20) {
            shield(88)
            VStack(alignment: .leading, spacing: 2) {
                title(20)
                if let since = state.since { timer(since, size: 14) } else { note(words.note) }
                button(height: 40).padding(.top, 10)
            }
        }
    }

    private var large: some View {
        // A large widget is ~300 pt tall on the smallest iPad and ~380 on a
        // big iPhone; take the roomier layout only where it fits.
        ViewThatFits(in: .vertical) {
            large(emblem: 120, spacing: 16)
            large(emblem: 84, spacing: 10)
        }
    }

    private func large(emblem: CGFloat, spacing: CGFloat) -> some View {
        VStack(spacing: spacing) {
            Spacer(minLength: 0)
            hero(emblem: emblem)
            Spacer(minLength: 0)
            details
            button(height: 44)
        }
    }

    private var extraLarge: some View {
        HStack(spacing: 24) {
            hero(emblem: 150).frame(maxWidth: .infinity)
            VStack(alignment: .leading, spacing: 14) {
                Text("Sweep VPN").font(.system(size: 20, weight: .semibold))
                Spacer(minLength: 0)
                details
                button(height: 44)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func hero(emblem: CGFloat) -> some View {
        VStack(spacing: 4) {
            shield(emblem).padding(.bottom, 12)
            title(24)
            if let since = state.since {
                timer(since, size: 16).multilineTextAlignment(.center)
            } else {
                note(words.note)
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
    }

    private func row(_ label: String, @ViewBuilder value: () -> some View) -> some View {
        HStack {
            Text(label).foregroundStyle(Palette.sub)
            Spacer(minLength: 8)
            value()
        }
        .font(.system(size: 13))
        .lineLimit(1).minimumScaleFactor(0.8)
    }

    /// The shield at rest. A widget cannot animate, so "connecting" is one still
    /// moment of the sweep. Tinted Home Screens keep only opacity, not colour.
    private func shield(_ width: CGFloat) -> some View {
        let pose: ShieldPose = switch state.phase {
        case .on: ShieldPose(on: 1, green: 1)
        case .connecting: ShieldPose(busy: 1, head: 200)
        case .off, .disconnecting: ShieldPose()
        }
        return ShieldDrawing(pose: pose, width: width)
            .opacity(mode != .fullColor && state.phase != .on ? 0.4 : 1)
            .widgetAccentable()
            .accessibilityHidden(true)
    }

    private func title(_ size: CGFloat) -> some View {
        Text(words.title)
            .font(.system(size: size, weight: .semibold))
            .lineLimit(1).minimumScaleFactor(0.75)
    }

    private func note(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 13))
            .foregroundStyle(Palette.sub)
            .lineLimit(2).minimumScaleFactor(0.8)
    }

    private var words: (title: String, note: String) {
        switch state.phase {
        case .on: ("Connected", "Traffic goes through WARP")
        case .connecting: ("Connecting", "This takes a few seconds")
        case .disconnecting: ("Disconnecting", "This takes a few seconds")
        case .off: ("Not connected", "Traffic is direct")
        }
    }

    private func timer(_ since: Date, size: CGFloat) -> some View {
        Text(since, style: .timer)
            .font(.system(size: size))
            .monospacedDigit()
            .lineLimit(1)
    }

    private func button(height: CGFloat) -> some View {
        let solid = !state.isOn, tinted = mode != .fullColor
        return Button(intent: SetVPNIntent(!state.isOn)) {
            Text(state.isOn ? "Disconnect" : "Connect")
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(solid && !tinted ? Palette.onInk : Palette.ink)
                .frame(maxWidth: .infinity, minHeight: height)
                .background((solid ? Palette.ink : Palette.fill).opacity(tinted ? 0.2 : 1), in: .capsule)
        }
        .buttonStyle(.plain)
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
