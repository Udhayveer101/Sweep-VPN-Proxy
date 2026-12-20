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
    let on: Bool
}

struct VPNTimeline: TimelineProvider {
    func placeholder(in context: Context) -> VPNEntry { VPNEntry(date: .now, on: false) }

    func getSnapshot(in context: Context, completion: @escaping @Sendable (VPNEntry) -> Void) {
        Task { completion(VPNEntry(date: .now, on: await VPNSwitch.isOn())) }
    }

    func getTimeline(in context: Context, completion: @escaping @Sendable (Timeline<VPNEntry>) -> Void) {
        Task {
            let entry = VPNEntry(date: .now, on: await VPNSwitch.isOn())
            // The app and the button reload it; this catches a drop while neither ran.
            completion(Timeline(entries: [entry], policy: .after(.now + 15 * 60)))
        }
    }
}

struct SweepHomeWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: VPNSwitch.widgetKind, provider: VPNTimeline()) { entry in
            VPNWidgetView(on: entry.on)
                .containerBackground(.fill.tertiary, for: .widget)
        }
        .configurationDisplayName("Sweep VPN")
        .description("Connect or disconnect without opening the app.")
        .supportedFamilies([.systemSmall])
    }
}

struct VPNWidgetView: View {
    let on: Bool

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: on ? "lock.shield.fill" : "shield.slash")
                .font(.system(size: 34, weight: .medium))
                .foregroundStyle(on ? .green : .secondary)
            Text(on ? "Connected" : "Not connected")
                .font(.subheadline.weight(.semibold))
                .minimumScaleFactor(0.8).lineLimit(1)
            Button(intent: SetVPNIntent(!on)) {
                Text(on ? "Disconnect" : "Connect").font(.footnote.weight(.semibold))
            }
            .buttonStyle(.borderedProminent)
            .tint(on ? .gray : .blue)
        }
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
