#!/usr/bin/env swift
// Generate Apple HIG-compliant macOS squircle AppIcon.icns from a 1024x1024 source PNG.

import AppKit
import Foundation

guard CommandLine.arguments.count >= 3 else {
    fputs("Usage: make_icon.swift <source.png> <output.icns>\n", stderr)
    exit(1)
}

let srcURL = URL(fileURLWithPath: CommandLine.arguments[1])
let outIcnsURL = URL(fileURLWithPath: CommandLine.arguments[2])

guard let srcImage = NSImage(contentsOf: srcURL) else {
    fputs("Error: could not load source image at \(srcURL.path)\n", stderr)
    exit(1)
}

func renderSquircleIcon(source: NSImage, canvasPx: Int) -> NSBitmapImageRep {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: canvasPx,
        pixelsHigh: canvasPx,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!
    rep.size = NSSize(width: canvasPx, height: canvasPx)

    NSGraphicsContext.saveGraphicsState()
    let ctx = NSGraphicsContext(bitmapImageRep: rep)!
    ctx.imageInterpolation = .high
    NSGraphicsContext.current = ctx

    let s = CGFloat(canvasPx)
    let inset = s * (100.0 / 1024.0)
    let boxSize = s - inset * 2.0
    let boxRect = NSRect(x: inset, y: inset, width: boxSize, height: boxSize)
    let cornerRadius = boxSize * 0.2237 // Apple macOS Big Sur+ continuous squircle ratio

    // Soft macOS dock drop shadow beneath the squircle
    let shadowPath = NSBezierPath(roundedRect: boxRect, xRadius: cornerRadius, yRadius: cornerRadius)
    NSGraphicsContext.saveGraphicsState()
    let shadow = NSShadow()
    shadow.shadowColor = NSColor(calibratedWhite: 0.0, alpha: 0.34)
    shadow.shadowOffset = NSSize(width: 0, height: -s * (14.0 / 1024.0))
    shadow.shadowBlurRadius = s * (26.0 / 1024.0)
    shadow.set()
    NSColor(calibratedRed: 0.04, green: 0.09, blue: 0.07, alpha: 1.0).setFill()
    shadowPath.fill()
    NSGraphicsContext.restoreGraphicsState()

    // Clip artwork cleanly to squircle
    NSGraphicsContext.saveGraphicsState()
    let clipPath = NSBezierPath(roundedRect: boxRect, xRadius: cornerRadius, yRadius: cornerRadius)
    clipPath.addClip()
    source.draw(
        in: boxRect,
        from: NSRect(origin: .zero, size: source.size),
        operation: .sourceOver,
        fraction: 1.0,
        respectFlipped: false,
        hints: [.interpolation: NSNumber(value: NSImageInterpolation.high.rawValue)]
    )

    // Subtle specular top/inner rim for crisp separation on dark and light Dock backgrounds
    let rimPath = NSBezierPath(
        roundedRect: boxRect.insetBy(dx: max(0.5, s * 0.002), dy: max(0.5, s * 0.002)),
        xRadius: max(1.0, cornerRadius - s * 0.002),
        yRadius: max(1.0, cornerRadius - s * 0.002)
    )
    rimPath.lineWidth = max(1.0, s * (3.5 / 1024.0))
    NSColor(calibratedRed: 0.45, green: 0.95, blue: 0.72, alpha: 0.22).setStroke()
    rimPath.stroke()
    NSGraphicsContext.restoreGraphicsState()

    NSGraphicsContext.restoreGraphicsState()
    return rep
}

let fm = FileManager.default
let tmpDir = fm.temporaryDirectory.appendingPathComponent("XboxProxyIcon-\(UUID().uuidString)")
let iconsetURL = tmpDir.appendingPathComponent("AppIcon.iconset")
try fm.createDirectory(at: iconsetURL, withIntermediateDirectories: true)
defer { try? fm.removeItem(at: tmpDir) }

let specs: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

for (name, px) in specs {
    let rep = renderSquircleIcon(source: srcImage, canvasPx: px)
    guard let data = rep.representation(using: .png, properties: [:]) else {
        fputs("Error: failed to encode \(name)\n", stderr)
        exit(1)
    }
    try data.write(to: iconsetURL.appendingPathComponent(name))
}

try fm.createDirectory(at: outIcnsURL.deletingLastPathComponent(), withIntermediateDirectories: true)
let proc = Process()
proc.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
proc.arguments = ["-c", "icns", iconsetURL.path, "-o", outIcnsURL.path]
try proc.run()
proc.waitUntilExit()
if proc.terminationStatus != 0 {
    fputs("Error: iconutil failed with status \(proc.terminationStatus)\n", stderr)
    exit(proc.terminationStatus)
}
print("Generated \(outIcnsURL.path)")
