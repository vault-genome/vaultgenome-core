// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// panel kept|free: a save panel as the console's window asks for one (deploy/console/macos/main.swift), for a file whose
// kind is asked for (kept) or not (free); it says the name the panel gives in the end. Of the branch
// trial/console-applications alone: it is not merged.
import AppKit
import UniformTypeIdentifiers

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 560), styleMask: [.titled], backing: .buffered, defer: false)
window.center()
window.makeKeyAndOrderFront(nil)
app.activate(ignoringOtherApps: true)
let panel = NSSavePanel()
panel.nameFieldStringValue = "Олег.vgpass"
panel.allowedContentTypes = CommandLine.arguments[1] == "kept" ? [UTType(filenameExtension: "vgpass")!] : []
panel.beginSheetModal(for: window) { answer in
    print(answer == .OK ? panel.url?.lastPathComponent ?? "nowhere" : "cancelled")
    exit(0)
}
app.run()
