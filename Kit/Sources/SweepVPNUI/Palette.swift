import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif

/// The app's colours, light and dark. Everything is neutral; green and red are
/// kept for the connection itself. The iPhone widget compiles this file too.
enum Palette {
    static let page = dynamic(0xF5F5F7, 0x1C1C1E)
    static let card = dynamic(0xFFFFFF, 0x2C2C2E)
    static let widget = dynamic(0xFFFFFF, 0x1C1C1E)
    static let fill = dynamic(0xE8E8ED, 0x3A3A3C)      // quiet buttons, fields, badges
    static let line = dynamic(0xE3E3E8, 0x3A3A3C)
    static let off = dynamic(0x8E8E93, 0x8E8E93)       // a switch that is off
    static let ink = dynamic(0x1D1D1F, 0xF5F5F7)       // text and primary buttons
    static let onInk = dynamic(0xFFFFFF, 0x1D1D1F)
    static let sub = dynamic(0x6E6E73, 0xA1A1A6)
    static let good = dynamic(0x248A3D, 0x30D158)
    static let danger = dynamic(0xD70015, 0xFF6961)
    static let warning = dynamic(0xB25000, 0xFFB340)

    private static func dynamic(_ light: UInt32, _ dark: UInt32) -> Color {
        #if os(macOS)
        Color(nsColor: NSColor(name: nil) {
            NSColor(rgb: $0.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light)
        })
        #else
        Color(uiColor: UIColor { UIColor(rgb: $0.userInterfaceStyle == .dark ? dark : light) })
        #endif
    }
}

#if os(macOS)
private typealias NativeColor = NSColor
#else
private typealias NativeColor = UIColor
#endif

private extension NativeColor {
    convenience init(rgb: UInt32) {
        self.init(red: CGFloat(rgb >> 16 & 255) / 255, green: CGFloat(rgb >> 8 & 255) / 255,
                  blue: CGFloat(rgb & 255) / 255, alpha: 1)
    }
}
