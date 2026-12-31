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
            completion(Timeline(entries: [VPNEntry(date: .now, state: state)],
                                policy: .after(.now + state.refreshAfter)))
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

/// Every size is one switch: tap anywhere to connect or disconnect. Bigger ones
/// draw the button, and add the start time and route.
struct VPNWidgetView: View {
    @Environment(\.widgetFamily) private var family
    @Environment(\.widgetRenderingMode) private var mode
    let state: VPNSwitch.State

    var body: some View {
        Group {
            if !state.isSetUp {
                notSetUp
            } else {
                // A toggle, not a button: WidgetKit flips it the instant it is
                // tapped, so the whole widget answers before the intent has.
                Toggle(isOn: state.isOn, intent: SetVPNIntent(!state.isOn)) { EmptyView() }
                    .toggleStyle(DrawnToggle { wantsOn in
                        let phase = wantsOn == state.isOn ? state.phase : wantsOn ? .connecting : .disconnecting
                        layout(phase)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .contentShape(.rect)
                    })
            }
        }
        .foregroundStyle(Palette.ink)
    }

    @ViewBuilder private func layout(_ phase: VPNSwitch.Phase) -> some View {
        switch family {
        case .systemMedium: medium(phase)
        case .systemLarge: large(phase)
        case .systemExtraLarge: extraLarge(phase)
        default: small(phase)
        }
    }

    /// No switch: a tap opens the app, which is the only place to set up.
    private var notSetUp: some View {
        VStack(spacing: 6) {
            shield(.off, family == .systemSmall || family == .systemMedium ? 52 : 80)
            Text("Not set up").font(.system(size: 17, weight: .semibold))
            note("Open Sweep and connect once").multilineTextAlignment(.center)
        }
    }

    private func small(_ phase: VPNSwitch.Phase) -> some View {
        VStack(spacing: 2) {
            shield(phase, 60)
            Spacer(minLength: 4)
            title(phase, 17)
            if phase == .on, let since = state.since {
                timer(since, size: 13)
            } else {
                note(phase == .on ? "Tap to disconnect" : phase == .off ? "Tap to connect" : "Please wait")
            }
        }
    }

    private func medium(_ phase: VPNSwitch.Phase) -> some View {
        HStack(spacing: 16) {
            shield(phase, 84).frame(width: 104)
            VStack(alignment: .leading, spacing: 2) {
                Spacer(minLength: 0)
                title(phase, 22)
                subtitle(phase, size: 15)
                Spacer(minLength: 8)
                button(phase, height: 44)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func large(_ phase: VPNSwitch.Phase) -> some View {
        // A large widget is ~300 pt tall on the smallest iPad and ~380 on a
        // big iPhone; take the roomier layout only where it fits.
        ViewThatFits(in: .vertical) {
            large(phase, emblem: 120, spacing: 14)
            large(phase, emblem: 80, spacing: 8)
        }
    }

    private func large(_ phase: VPNSwitch.Phase, emblem: CGFloat, spacing: CGFloat) -> some View {
        VStack(spacing: spacing) {
            Spacer(minLength: 0)
            hero(phase, emblem: emblem)
            Spacer(minLength: 0)
            details(phase)
            button(phase, height: 48)
        }
    }

    private func extraLarge(_ phase: VPNSwitch.Phase) -> some View {
        HStack(spacing: 24) {
            hero(phase, emblem: 150).frame(maxWidth: .infinity)
            VStack(alignment: .leading, spacing: 14) {
                Text("Sweep VPN").font(.system(size: 20, weight: .semibold))
                Spacer(minLength: 0)
                details(phase)
                button(phase, height: 48)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func hero(_ phase: VPNSwitch.Phase, emblem: CGFloat) -> some View {
        VStack(spacing: 4) {
            shield(phase, emblem).padding(.bottom, 10)
            title(phase, 24)
            subtitle(phase, size: 16)
        }
    }

    @ViewBuilder private func subtitle(_ phase: VPNSwitch.Phase, size: CGFloat) -> some View {
        if phase == .on, let since = state.since {
            timer(since, size: size)
        } else {
            note(words(phase).note)
        }
    }

    private func details(_ phase: VPNSwitch.Phase) -> some View {
        VStack(spacing: 8) {
            if phase == .on, let since = state.since {
                row("Connected since") {
                    Text(since, format: Calendar.current.isDateInToday(since)
                         ? .dateTime.hour().minute()
                         : .dateTime.weekday().hour().minute())
                }
                Divider()
            }
            row("Route") { Text("Cloudflare WARP") }
        }
        .padding(12)
        .background(Palette.fill.opacity(mode == .fullColor ? 0.5 : 0.15), in: .rect(cornerRadius: 14, style: .continuous))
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

    private func shield(_ phase: VPNSwitch.Phase, _ width: CGFloat) -> some View {
        WidgetShield(phase: phase, width: width)
            .opacity(mode != .fullColor && phase == .off ? 0.4 : 1)
            .widgetAccentable()
            .accessibilityHidden(true)
    }

    private func title(_ phase: VPNSwitch.Phase, _ size: CGFloat) -> some View {
        Text(words(phase).title)
            .font(.system(size: size, weight: .semibold))
            .lineLimit(1).minimumScaleFactor(0.75)
            .contentTransition(.opacity)
    }

    private func note(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 13))
            .foregroundStyle(Palette.sub)
            .lineLimit(2).minimumScaleFactor(0.8)
    }

    private func words(_ phase: VPNSwitch.Phase) -> (title: String, note: String) {
        switch phase {
        case .on: ("Connected", "Traffic goes through WARP")
        case .connecting: ("Connecting", "This takes a few seconds")
        case .disconnecting: ("Disconnecting", "This takes a few seconds")
        case .off: ("Not connected", "Traffic is direct")
        }
    }

    /// A timer Text takes all the width offered, so it has to be told to centre.
    private func timer(_ since: Date, size: CGFloat) -> some View {
        Text(since, style: .timer)
            .font(.system(size: size))
            .foregroundStyle(Palette.sub)
            .monospacedDigit()
            .lineLimit(1)
            .multilineTextAlignment(family == .systemMedium ? .leading : .center)
    }

    /// Drawn only: the whole widget is the control.
    private func button(_ phase: VPNSwitch.Phase, height: CGFloat) -> some View {
        let solid = phase == .off || phase == .disconnecting, tinted = mode != .fullColor
        let label = switch phase {
        case .off: "Connect"
        case .on: "Disconnect"
        case .connecting, .disconnecting: words(phase).title + "\u{2026}"
        }
        return Text(label)
            .font(.system(size: 16, weight: .semibold))
            .foregroundStyle(solid && !tinted ? Palette.onInk : Palette.ink)
            .frame(maxWidth: .infinity, minHeight: height)
            .background((solid ? Palette.ink : Palette.fill).opacity(tinted ? 0.2 : 1), in: .capsule)
    }
}

private struct DrawnToggle<Content: View>: ToggleStyle {
    @ViewBuilder let content: (Bool) -> Content
    func makeBody(configuration: Configuration) -> some View { content(configuration.isOn) }
}

/// The app's shield, built from layers WidgetKit can move between two entries
/// (it cannot run the app's per-frame drawing): a band of light turns round
/// while connecting, then the solid shield pops in. A widget animation plays
/// once and lasts 2 s at most.
private struct WidgetShield: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let phase: VPNSwitch.Phase
    let width: CGFloat

    var body: some View {
        let turns: Double = switch phase {
        case .off: 0
        case .connecting: 2
        case .on: 3
        case .disconnecting: -1
        }
        let on = phase == .on
        ZStack {
            ShieldDrawing(pose: ShieldPose(), width: width)
            AngularGradient(stops: [.init(color: Palette.ink.opacity(0), location: 0.2),
                                    .init(color: Palette.ink, location: 0.92),
                                    .init(color: Palette.ink.opacity(0), location: 1)],
                            center: .center, angle: .degrees(-90))
                .frame(width: width * 1.8, height: width * 1.8)
                .rotationEffect(.degrees(reduceMotion ? 0 : turns * 360))
                .frame(width: width, height: width * 632 / 536)
                .mask { ShieldDrawing(pose: ShieldPose(on: 1), width: width) }
                .opacity(phase == .connecting ? 1 : 0)
            ShieldDrawing(pose: ShieldPose(on: 1, green: 1), width: width)
                .scaleEffect(on || reduceMotion ? 1 : 0.5)
                .opacity(on ? 1 : 0)
        }
        .animation(reduceMotion ? nil : on ? .spring(duration: 0.7, bounce: 0.45) : .easeInOut(duration: 1.8),
                   value: turns)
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
                Label(isOn ? "On" : "Off", systemImage: isOn ? "lock.shield.fill" : "shield.slash")
            }
            .tint(.green)
        }
        .displayName("Sweep VPN")
        .description("Connect or disconnect without opening the app.")
    }
}
