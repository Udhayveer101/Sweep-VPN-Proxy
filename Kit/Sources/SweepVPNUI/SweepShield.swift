import SwiftUI

/// The Sweep shield as a live status mark: grey when off, a band of light
/// circling while connecting, solid with a green centre when connected, and a
/// red centre when the connection failed.
///
/// Any phase can follow any other at any moment. The motion is carried by
/// springs, so a change picks up from whatever is on screen. Nothing is drawn
/// between changes, and Reduce Motion replaces the sweep with a plain fade.
public struct SweepShield: View {
    public enum Phase: Sendable, Equatable { case off, connecting, on, failed }

    private let phase: Phase
    private let width: CGFloat
    @State private var motion: ShieldMotion
    @State private var running: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public init(phase: Phase, width: CGFloat = 160) {
        self.phase = phase
        self.width = width
        _motion = State(initialValue: ShieldMotion(phase: phase))
        _running = State(initialValue: phase == .connecting)
    }

    public var body: some View {
        TimelineView(.animation(paused: !running)) { timeline in
            let pose = motion.pose(at: timeline.date, still: reduceMotion)
            ShieldDrawing(pose: pose, width: width)
                .onChange(of: pose.settled) { _, _ in
                    // Ask the model, not the pose: a new phase may have started since.
                    if motion.settled { running = false }
                }
        }
        .onChange(of: phase) { _, new in
            motion.go(new)
            running = true
        }
        .accessibilityHidden(true)   // the status text next to it says the same thing
    }
}

/// Everything one frame needs.
struct ShieldPose: Equatable {
    var busy = 0.0      // strength of the circling band
    var on = 0.0        // how far the solid fill has come round
    var green = 0.0
    var red = 0.0
    var press = 0.0     // the small give when the phase changes
    var head = 0.0      // degrees clockwise from the top
    var still = false   // Reduce Motion
    var settled = true

    /// How much ink the ring carries `behind` degrees behind the band's head.
    /// 0 and 360 are the same place on the ring and must return the same value,
    /// or an edge shows where the sweep stopped. The band and the fill are both
    /// zero there, and `flat` lifts the whole ring to one even tone.
    func ink(behind: Double) -> Double {
        if still { return max(on, busy * 0.4) }
        let band = pow(unit(1 - behind / 290), 1.6) * smooth(behind / 30)
        let fill = smooth((on * 480 - behind) / 110) * smooth(behind / 34)
        let flat = smooth((on - 0.72) / 0.26)
        return max(busy * band, fill, flat)
    }

    /// The centre keeps its grey until the green or red covers it.
    var core: Double { max(busy * 0.35, on * 0.42) }
}

/// Springs behind the shield. Stepped by the clock of whoever draws it.
final class ShieldMotion {
    private struct Spring {
        var x = 0.0, v = 0.0
        mutating func step(to target: Double, speed w: Double, damping z: Double = 1, dt: Double) {
            v += (w * w * (target - x) - 2 * z * w * v) * dt
            x += v * dt
        }
    }

    private(set) var phase: SweepShield.Phase
    private(set) var settled: Bool
    private var previous: SweepShield.Phase
    private var busy = Spring(), on = Spring(), green = Spring(), red = Spring(), press = Spring()
    private var head = 0.0
    private var since = 0.0
    private var last: Date?

    /// Starts in its finished state: an app opened while connected shows
    /// "connected" at once instead of replaying the connection.
    init(phase: SweepShield.Phase) {
        self.phase = phase
        previous = phase
        settled = phase != .connecting
        land()
    }

    func go(_ new: SweepShield.Phase) {
        guard new != phase else { return }
        previous = phase
        phase = new
        since = 0
        if settled { last = nil }
        settled = false
        if new == .connecting, on.x < 0.05, busy.x < 0.05 { head = 0 }
        if new != .on { press.v -= 1.1 }
    }

    /// Repeated calls with the same date return the same pose, so SwiftUI may
    /// evaluate the view as often as it likes.
    func pose(at date: Date, still: Bool) -> ShieldPose {
        if !settled {
            let gap = last.map { date.timeIntervalSince($0) } ?? 1.0 / 60
            last = date
            // A long gap is a stall or a hidden window. Carry on from there, do not jump.
            if gap > 0 { advance(min(gap, 0.05), still: still) }
        }
        return ShieldPose(busy: unit(busy.x), on: unit(on.x), green: unit(green.x), red: unit(red.x),
                          press: still ? 0 : press.x, head: head, still: still, settled: settled)
    }

    func advance(_ time: Double, still: Bool = false) {
        since += time
        let connecting = phase == .connecting
        if !still {
            let pace = min(1, busy.x + (phase == .on ? 0.7 * (1 - on.x) : 0))
            head = (head + time * 250 * max(0, pace)).truncatingRemainder(dividingBy: 360)
        }
        // On disconnect the green goes out first, then the ring unwinds.
        let holdsRing = phase == .on || (phase == .off && previous == .on && since < 0.12)
        let steps = max(1, Int((time * 240).rounded(.up))), dt = time / Double(steps)
        for _ in 0..<steps {
            busy.step(to: connecting ? 1 : 0, speed: connecting ? 14 : 8, dt: dt)
            on.step(to: holdsRing ? 1 : 0, speed: 7.5, dt: dt)
            green.step(to: phase == .on && since > 0.26 ? 1 : 0, speed: phase == .on ? 9 : 12, dt: dt)
            red.step(to: phase == .failed && since > 0.12 ? 1 : 0, speed: 9, dt: dt)
            press.step(to: 0, speed: 15, damping: 0.55, dt: dt)
        }
        let quiet = [busy, on, green, red, press].allSatisfy { abs($0.v) < 0.004 }
        if !connecting, since > 1, quiet { land() }
    }

    /// Lands exactly on the finished state, so no near-miss stays on screen.
    private func land() {
        guard phase != .connecting else { return }
        busy = Spring(); press = Spring()
        on = Spring(x: phase == .on ? 1 : 0)
        green = Spring(x: phase == .on ? 1 : 0)
        red = Spring(x: phase == .failed ? 1 : 0)
        settled = true
    }
}

/// Draws one pose. Separate from the clock so tests can render any moment.
struct ShieldDrawing: View {
    let pose: ShieldPose
    let width: CGFloat
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let margin = width * 0.16     // room for the press
        Color.clear
            .frame(width: width, height: width * ShieldShape.box.height / ShieldShape.box.width)
            .overlay {
                Canvas { context, size in draw(&context, size) }
                    .padding(-margin)
                    .allowsHitTesting(false)
            }
    }

    private func draw(_ context: inout GraphicsContext, _ size: CGSize) {
        let ink = ShieldInk(dark: scheme == .dark), centre = ShieldShape.centre, box = ShieldShape.box
        let scale = width / box.width
        context.translateBy(x: size.width / 2 + (centre.x - box.midX) * scale,
                            y: size.height / 2 + (centre.y - box.midY) * scale)
        context.scaleBy(x: scale * (1 + pose.press), y: scale * (1 + pose.press))
        context.translateBy(x: -centre.x, y: -centre.y)

        shade(context, ink.greenLight, size: 0.7 + 0.3 * pose.green, strength: 0.8 * pose.green)
        shade(context, ink.redLight, size: 1, strength: 0.6 * pose.red)

        context.fill(ShieldShape.ring, with: .color(ink.off))
        if pose.busy > 0.002 || pose.on > 0.002 {
            // The gradient runs clockwise from the band's head, which is 360 behind itself.
            let stops = (0...72).map { i in
                Gradient.Stop(color: ink.on.opacity(pose.ink(behind: 360 - Double(i) * 5)),
                              location: Double(i) / 72)
            }
            context.fill(ShieldShape.ring, with: .conicGradient(Gradient(stops: stops), center: centre,
                                                                angle: .degrees(pose.head - 90)))
        }

        context.fill(ShieldShape.core, with: .color(ink.off))
        context.fill(ShieldShape.core, with: .color(ink.on.opacity(pose.core)))
        context.fill(ShieldShape.core, with: .color(ink.green.opacity(pose.green)))
        context.fill(ShieldShape.core, with: .color(ink.red.opacity(pose.red)))
    }

    /// A soft coloured shadow of the centre pane. It lies under the panes, so it fills
    /// the gap round the centre and spills a little way into the gaps between them.
    private func shade(_ context: GraphicsContext, _ color: Color, size: Double, strength: Double) {
        guard strength > 0.002 else { return }
        let c = ShieldShape.centre, grow = 1.22 * size
        var soft = context
        soft.addFilter(.blur(radius: 22 * grow))   // in the shield's own units; the context scales it
        soft.translateBy(x: c.x, y: c.y)
        soft.scaleBy(x: grow, y: grow)
        soft.translateBy(x: -c.x, y: -c.y)
        soft.fill(ShieldShape.core, with: .color(color.opacity(strength)))
    }
}

private struct ShieldInk {
    let off, on, green, red, greenLight, redLight: Color
    init(dark: Bool) {
        func hex(_ v: UInt32) -> Color {
            Color(.sRGB, red: Double(v >> 16 & 255) / 255, green: Double(v >> 8 & 255) / 255,
                  blue: Double(v & 255) / 255)
        }
        off = hex(dark ? 0x3A3A3C : 0xD8D8DD)
        on = hex(dark ? 0xF5F5F7 : 0x1D1D1F)
        green = hex(dark ? 0x2DB34D : 0x2EB24F)
        red = hex(dark ? 0xE25A53 : 0xC62430)
        greenLight = hex(dark ? 0x30D158 : 0x34C759)
        redLight = hex(dark ? 0xFF6961 : 0xD70015)
    }
}

/// The app icon's panes, in the icon's own 1024-point space
/// (docs/icon-redesign/final/svg/mono-black.svg).
private enum ShieldShape {
    static let box = CGRect(x: 244, y: 191, width: 536, height: 632)
    static let centre = CGPoint(x: 512, y: 492)

    static let ring: Path = {
        let right: [[(CGFloat, CGFloat)]] = [
            [(745.1, 287.5), (612.8, 393.0), (530.6, 360.5), (533.5, 203.8)],
            [(746.7, 573.3), (627.0, 524.0), (633.8, 423.6), (763.2, 327.4)],
            [(533.2, 800.7), (530.5, 636.4), (611.6, 557.9), (728.1, 611.9)],
        ]
        var ring = Path()
        for pane in right {
            ring.addPath(outline(pane))
            ring.addPath(outline(pane.map { (1024 - $0.0, $0.1) }))
        }
        return ring
    }()
    static let core = outline([(436.2, 526.7), (429.6, 427.7), (512, 395.1),
                               (594.4, 427.7), (587.8, 526.7), (512, 600)])

    /// Corners rounded by 9, then grown by 9 all round, as the icon draws them.
    private static func outline(_ corners: [(CGFloat, CGFloat)]) -> Path {
        let points = corners.map { CGPoint(x: $0.0, y: $0.1) }, n = points.count
        var path = Path()
        path.move(to: CGPoint(x: (points[n - 1].x + points[0].x) / 2, y: (points[n - 1].y + points[0].y) / 2))
        for i in 0..<n { path.addArc(tangent1End: points[i], tangent2End: points[(i + 1) % n], radius: 9) }
        path.closeSubpath()
        return path.union(path.strokedPath(StrokeStyle(lineWidth: 18, lineJoin: .round)))
    }
}

private func unit(_ x: Double) -> Double { min(1, max(0, x)) }
private func smooth(_ x: Double) -> Double { let u = unit(x); return u * u * (3 - 2 * u) }

#Preview("Every change") {
    @Previewable @State var phase = SweepShield.Phase.off
    VStack(spacing: 40) {
        SweepShield(phase: phase)
        HStack {
            Button("Off") { phase = .off }
            Button("Connecting") { phase = .connecting }
            Button("Connected") { phase = .on }
            Button("Failed") { phase = .failed }
        }
    }
    .padding(80)
}
