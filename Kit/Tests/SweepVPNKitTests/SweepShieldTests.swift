import XCTest
import SwiftUI
@testable import SweepVPNUI

@MainActor
final class SweepShieldTests: XCTestCase {
    private typealias Phase = SweepShield.Phase
    private static let frame = 1.0 / 60

    /// Every change the app can ask for, including ones that interrupt another.
    private static let script: [(Phase, Double)] = [
        (.connecting, 2.3), (.on, 2), (.off, 2),            // the usual round trip
        (.connecting, 0.5), (.off, 2),                      // cancelled early
        (.connecting, 7), (.failed, 2), (.connecting, 1), (.on, 2),   // failed, retried
        (.connecting, 3), (.on, 0.1), (.connecting, 1), (.on, 2),     // dropped, flapping
        (.failed, 2), (.off, 2),
    ]

    private func play(_ body: (Phase, ShieldPose) -> Void) {
        let motion = ShieldMotion(phase: .off)
        var now = Date(timeIntervalSinceReferenceDate: 0)
        for (phase, time) in Self.script {
            motion.go(phase)
            for _ in 0..<Int(time / Self.frame) {
                now += Self.frame
                body(phase, motion.pose(at: now, still: false))
            }
        }
    }

    /// The reported fault: a lighter wedge where the sweep stopped.
    func testNoEdgeShowsWhereTheSweepEnds() {
        play { phase, pose in
            XCTAssertEqual(pose.ink(behind: 0), pose.ink(behind: 360), accuracy: 0.004, "\(phase) \(pose)")
        }
    }

    func testConnectedRingIsOneEvenTone() {
        let motion = ShieldMotion(phase: .connecting)
        motion.advance(1.7)
        motion.go(.on)
        for _ in 0..<150 { motion.advance(Self.frame) }
        let pose = motion.pose(at: .now, still: false)
        XCTAssertTrue(pose.settled)
        for behind in stride(from: 0.0, through: 360, by: 1) { XCTAssertEqual(pose.ink(behind: behind), 1) }
    }

    func testNothingJumpsBetweenFrames() {
        var last: ShieldPose?
        play { phase, pose in
            if let last {
                for (a, b) in [(last.busy, pose.busy), (last.on, pose.on), (last.green, pose.green),
                               (last.red, pose.red), (last.press, pose.press)] {
                    XCTAssertLessThan(abs(a - b), 0.12, "\(phase)")
                }
            }
            last = pose
        }
    }

    func testEachPhaseLandsExactlyAndStopsDrawing() {
        for (phase, on, green, red) in [(Phase.off, 0.0, 0.0, 0.0), (.on, 1, 1, 0), (.failed, 0, 0, 1)] {
            for start in [Phase.off, .connecting, .on, .failed] where start != phase {
                let motion = ShieldMotion(phase: start)
                motion.go(phase)
                for _ in 0..<150 { motion.advance(Self.frame) }
                let pose = motion.pose(at: .now, still: false)
                XCTAssertTrue(pose.settled, "\(start) to \(phase)")
                XCTAssertEqual([pose.on, pose.green, pose.red, pose.busy], [on, green, red, 0])
            }
        }
    }

    func testConnectingNeverSettlesAndRespondsOnTheFirstFrame() {
        let motion = ShieldMotion(phase: .off)
        motion.go(.connecting)
        let first = motion.pose(at: .now, still: false)
        XCTAssertGreaterThan(first.busy, 0)
        XCTAssertLessThan(first.press, 0)
        for _ in 0..<3600 { motion.advance(Self.frame) }
        XCTAssertFalse(motion.settled)
    }

    func testOpensAlreadyFinishedAndSameDateGivesSamePose() {
        XCTAssertEqual(ShieldMotion(phase: .on).pose(at: .now, still: false),
                       ShieldPose(on: 1, green: 1))
        let motion = ShieldMotion(phase: .off), now = Date.now
        motion.go(.connecting)
        XCTAssertEqual(motion.pose(at: now, still: false), motion.pose(at: now, still: false))
    }

    func testReduceMotionDoesNotTurn() {
        let motion = ShieldMotion(phase: .off)
        motion.go(.connecting)
        for _ in 0..<60 { motion.advance(Self.frame, still: true) }
        let pose = motion.pose(at: .now, still: true)
        XCTAssertEqual(pose.head, 0)
        XCTAssertEqual(pose.press, 0)
        XCTAssertEqual(pose.ink(behind: 10), pose.ink(behind: 200))
        XCTAssertGreaterThan(pose.ink(behind: 10), 0.3)
    }

    #if os(macOS)
    /// Writes a filmstrip to the temporary directory for looking at.
    func testRendersFilmstrip() throws {
        let shots: [(Phase, [Int])] = [(.connecting, [3, 24, 72, 140]), (.on, [6, 14, 24, 36, 120]),
                                       (.off, [6, 14, 24, 40]), (.connecting, [60]), (.failed, [6, 14, 120])]
        let motion = ShieldMotion(phase: .off)
        var poses: [ShieldPose] = []
        for (phase, frames) in shots {
            motion.go(phase)
            for i in 1...(frames.last ?? 1) {
                motion.advance(Self.frame)
                if frames.contains(i) { poses.append(motion.pose(at: .distantPast, still: false)) }
            }
        }
        let strip = VStack(spacing: 0) {
            ForEach([ColorScheme.light, .dark], id: \.self) { scheme in
                HStack(spacing: 24) {
                    ForEach(Array(poses.enumerated()), id: \.offset) { ShieldDrawing(pose: $0.element, width: 80) }
                }
                .padding(30)
                .background(scheme == .dark ? Color(red: 0.11, green: 0.11, blue: 0.118)
                                            : Color(red: 0.961, green: 0.961, blue: 0.969))
                .environment(\.colorScheme, scheme)
            }
        }
        let renderer = ImageRenderer(content: strip)
        let image = try XCTUnwrap(renderer.nsImage)
        let png = try XCTUnwrap(NSBitmapImageRep(data: XCTUnwrap(image.tiffRepresentation))?
            .representation(using: .png, properties: [:]))
        try png.write(to: URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("sweep-shield.png"))
        XCTAssertGreaterThan(image.size.width, 1000)
    }
    #endif
}
