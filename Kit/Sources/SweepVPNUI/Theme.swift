import SwiftUI

/// Text sizes that differ between a window at arm's length and a phone.
enum Metrics {
    #if os(macOS)
    static let title: CGFloat = 26, sheetTitle: CGFloat = 17, body: CGFloat = 13, note: CGFloat = 11
    static let row: CGFloat = 44, radius: CGFloat = 12
    #else
    static let title: CGFloat = 32, sheetTitle: CGFloat = 26, body: CGFloat = 17, note: CGFloat = 13
    static let row: CGFloat = 52, radius: CGFloat = 18
    #endif
}

extension View {
    /// Root of a window or sheet. Follows the system's light or dark setting.
    func sweepPage() -> some View {
        font(.system(size: Metrics.body))
            .foregroundStyle(Palette.ink)
            .tint(Palette.ink)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Palette.page.ignoresSafeArea())
    }

    func sweepCard() -> some View {
        background(Palette.card, in: .rect(cornerRadius: Metrics.radius, style: .continuous))
    }

    /// Small supporting text under a row or a group.
    func noteStyle(_ color: Color = Palette.sub) -> some View {
        font(.system(size: Metrics.note)).foregroundStyle(color)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// Capsule buttons. One solid button per screen; the rest are quiet.
struct PillButtonStyle: ButtonStyle {
    enum Size { case small, main }
    var solid = false
    var size = Size.small
    @Environment(\.isEnabled) private var enabled

    private var height: CGFloat {
        #if os(macOS)
        size == .main ? 40 : 30
        #else
        size == .main ? 54 : 40
        #endif
    }

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: size == .main ? Metrics.body + (Metrics.body < 17 ? 1 : 0) : min(Metrics.body, 15),
                          weight: .semibold))
            .lineLimit(1)
            .padding(.horizontal, 18)
            .frame(maxWidth: size == .main ? .infinity : nil, minHeight: height)
            .foregroundStyle(solid ? Palette.onInk : Palette.ink)
            .background(solid ? Palette.ink : Palette.fill, in: .capsule)
            .contentShape(.capsule)
            .opacity(enabled ? (configuration.isPressed ? 0.7 : 1) : 0.4)
    }
}

/// Plain text that acts, like "Check connection".
struct TextButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .fontWeight(.medium)
            .padding(.horizontal, 12).frame(minHeight: Metrics.row)
            .contentShape(.rect)
            .opacity(configuration.isPressed ? 0.5 : 1)
    }
}

/// The system switch always has a white thumb, which disappears on the light
/// track this palette uses in dark mode.
struct SweepSwitchStyle: ToggleStyle {
    @Environment(\.isEnabled) private var enabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    #if os(macOS)
    private let width: CGFloat = 38, height: CGFloat = 22
    #else
    private let width: CGFloat = 50, height: CGFloat = 30
    #endif

    func makeBody(configuration: Configuration) -> some View {
        let on = configuration.isOn
        Button { configuration.isOn.toggle() } label: {
            HStack(spacing: 20) {
                configuration.label.frame(maxWidth: .infinity, alignment: .leading)
                Capsule().fill(on ? Palette.ink : Palette.off)
                    .frame(width: width, height: height)
                    .overlay(alignment: on ? .trailing : .leading) {
                        Circle().fill(on ? Palette.onInk : .white).padding(2)
                    }
            }
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .opacity(enabled ? 1 : 0.5)
        .animation(reduceMotion ? nil : .easeOut(duration: 0.16), value: on)
        .accessibilityRepresentation { Toggle(isOn: configuration.$isOn) { configuration.label } }
    }
}

/// Title and Done at the top of every sheet.
struct SheetHeader<Actions: View>: View {
    let title: String
    let done: () -> Void
    @ViewBuilder var actions: Actions

    var body: some View {
        HStack(spacing: 8) {
            Text(title).font(.system(size: Metrics.sheetTitle, weight: .semibold))
                .accessibilityAddTraits(.isHeader)
            Spacer()
            actions
            Button("Done", action: done).keyboardShortcut(.cancelAction)
        }
        .buttonStyle(PillButtonStyle())
        .padding(.horizontal, 20)
        .padding(.top, Metrics.body < 17 ? 14 : 24).padding(.bottom, 14)
    }
}

extension SheetHeader where Actions == EmptyView {
    init(title: String, done: @escaping () -> Void) {
        self.init(title: title, done: done) { EmptyView() }
    }
}

/// A titled group of rows on a card, with an optional note under it.
struct RowGroup<Content: View>: View {
    var title: String?
    var note: String?
    var noteColor = Palette.sub
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let title {
                Text(title).font(.system(size: min(Metrics.body, 15), weight: .semibold))
                    .padding(.horizontal, 16).accessibilityAddTraits(.isHeader)
            }
            VStack(alignment: .leading, spacing: 0) { content }
                .frame(maxWidth: .infinity, alignment: .leading)
                .sweepCard()
            if let note { Text(note).noteStyle(noteColor).padding(.horizontal, 16) }
        }
    }
}

struct RowDivider: View {
    var body: some View { Palette.line.frame(height: 1).padding(.leading, 16).accessibilityHidden(true) }
}

/// Row padding shared by everything inside a `RowGroup`.
extension View {
    func groupRow() -> some View {
        padding(.horizontal, 16).padding(.vertical, 8)
            .frame(maxWidth: .infinity, minHeight: Metrics.row, alignment: .leading)
    }
}

struct SwitchRow: View {
    let title: String
    var detail: String?
    @Binding var isOn: Bool

    var body: some View {
        Toggle(isOn: $isOn) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                if let detail { Text(detail).noteStyle() }
            }
        }
        .toggleStyle(SweepSwitchStyle())
        .groupRow()
    }
}

struct ValueRow: View {
    let title: String
    let value: String

    var body: some View {
        HStack {
            Text(title)
            Spacer(minLength: 12)
            Text(value).foregroundStyle(Palette.sub).monospacedDigit().textSelection(.enabled)
        }
        .groupRow()
        .accessibilityElement(children: .combine)
    }
}

struct LinkRow: View {
    let title: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack {
                Text(title)
                Spacer(minLength: 12)
                Image(systemName: "chevron.right").font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(Palette.sub).accessibilityHidden(true)
            }
            .groupRow().contentShape(.rect)
        }
        .buttonStyle(.plain)
    }
}

/// A tick box beside text whose links have to stay clickable, so the text is
/// not part of the button.
struct TickRow<Label: View>: View {
    @Binding var isOn: Bool
    let name: String
    @ViewBuilder var label: Label

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Button { isOn.toggle() } label: {
                Image(systemName: isOn ? "checkmark.square.fill" : "square")
                    .font(.system(size: Metrics.body + 3))
                    .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityRepresentation { Toggle(name, isOn: $isOn) }
            label
        }
    }
}

extension View {
    /// Text field on a card.
    func sweepField() -> some View {
        textFieldStyle(.plain)
            .padding(.horizontal, 10).frame(minHeight: Metrics.body < 17 ? 30 : 44)
            .background(Palette.fill, in: .rect(cornerRadius: 8, style: .continuous))
    }
}

/// What a list says when there is nothing in it.
struct EmptyNote<Actions: View>: View {
    let title: String
    let detail: String
    @ViewBuilder var actions: Actions

    var body: some View {
        VStack(spacing: 8) {
            Text(title).fontWeight(.semibold)
            Text(detail).foregroundStyle(Palette.sub).frame(maxWidth: 320)
                .fixedSize(horizontal: false, vertical: true)
            VStack(spacing: 8) { actions }.buttonStyle(PillButtonStyle()).padding(.top, 8)
        }
        .multilineTextAlignment(.center)
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
