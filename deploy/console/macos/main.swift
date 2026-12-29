// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// The console's window on macOS (ADR 0039, ADR 0046). It runs the vgconsole program beside it in the application and
// shows that program's page. Nothing is verified or decided here: this is the window, its menu, and the panels that
// choose a file and save one.

import AppKit
import UniformTypeIdentifiers
import WebKit

@MainActor
final class Console: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate {
    private let web: WKWebView
    private let window: NSWindow
    private let paper = NSColor(name: nil) {
        $0.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
            ? NSColor(srgbRed: 0.110, green: 0.110, blue: 0.118, alpha: 1)
            : NSColor(srgbRed: 0.984, green: 0.984, blue: 0.992, alpha: 1)
    }
    /// Our end of the program's standard input. While it is open the program knows that this window stands; it ends by
    /// itself some time after, once nothing that was signed here is on its way. This window never ends it.
    private var held: Pipe?
    private var page: URL?
    private var failed = false // it could not be loaded, or not be kept
    private var began = ContinuousClock.now
    private var title: NSKeyValueObservation?
    /// Passes a person opened, from the menu or in the Finder, that no page has answered for yet.
    private var passes: [URL] = []
    private var giving = 0, given = 0 // the number of the giving that is not over yet, or 0, and of the last one
    private var goes = false // the page is going to another with the last one, and is given no more

    override init() {
        let settings = WKWebViewConfiguration()
        settings.websiteDataStore = .nonPersistent()
        // The window's buttons lie on the page: a page that leaves no room for them by itself does so by this name.
        settings.userContentController.addUserScript(WKUserScript(
            source: "document.documentElement.classList.add('under-buttons')", injectionTime: .atDocumentStart, forMainFrameOnly: true))
        web = WKWebView(frame: .zero, configuration: settings)
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1180, height: 780),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
        super.init()
    }

    func applicationWillFinishLaunching(_ notification: Notification) {
        NSApp.mainMenu = menu()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        web.navigationDelegate = self
        web.uiDelegate = self
        web.underPageBackgroundColor = paper
        title = web.observe(\.title) { [weak self] _, _ in Task { @MainActor in self?.again() } }
        window.title = "Vault Genome"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.titlebarSeparatorStyle = .none
        window.toolbar = NSToolbar()
        window.toolbarStyle = .unified
        window.backgroundColor = paper
        window.minSize = NSSize(width: 820, height: 620)
        window.contentView = web
        window.center()
        window.setFrameAutosaveName("VaultGenome")
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        start()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool { true }

    // MARK: the program

    /// Runs the program, and shows its page: the first line it says is where that is, or why there is none. One that
    /// runs already is asked by the new one, which says where that one's page is, and leaves.
    private func start() {
        began = .now
        page = nil
        let program = Process(), input = Pipe(), output = Pipe()
        program.executableURL = Bundle.main.url(forAuxiliaryExecutable: "vgconsole")
        program.arguments = ["--window"] + named("--data-dir")
        program.standardInput = input
        program.standardOutput = output
        do { try program.run() } catch { return fail(error.localizedDescription) }
        held = input
        Task {
            var said = ""
            do { for try await line in output.fileHandleForReading.bytes.lines { said = line; break } } catch { said = error.localizedDescription }
            guard let url = URL(string: said), url.scheme == "http", url.host() == "127.0.0.1" else { return fail(said) }
            page = url
            failed = false
            web.load(URLRequest(url: url))
        }
    }

    /// An argument this application was run with, as the program is to have it.
    private func named(_ name: String) -> [String] {
        let given = CommandLine.arguments
        guard let i = given.firstIndex(of: name), i + 1 < given.count else { return [] }
        return [name, given[i + 1]]
    }

    /// Whether the page is lost: it is titled Closed when its program is gone, or it could not be loaded, or not be kept.
    private var lost: Bool { failed || web.title?.hasPrefix("Closed") == true }

    /// The program of a page that is lost is run again, though no sooner than ten seconds after it was run last.
    private func again() {
        guard page != nil else { return } // it is being run
        guard lost else { return give() }
        let left = .seconds(10) - began.duration(to: .now)
        if left <= .zero { return start() }
        Task {
            try? await Task.sleep(for: left)
            again()
        }
    }

    private func fail(_ why: String) {
        let alert = NSAlert()
        alert.messageText = "Vault Genome could not start"
        alert.informativeText = why
        alert.runModal()
        NSApp.terminate(nil)
    }

    // MARK: passes

    func application(_ application: NSApplication, open urls: [URL]) {
        passes += urls.filter(\.isFileURL)
        give()
    }

    @objc private func openPass() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "vgpass") ?? .json, .json]
        panel.beginSheetModal(for: window) { [weak self] answer in
            guard let self, answer == .OK else { return }
            passes += panel.urls
            give()
        }
    }

    /// Gives the page one pass after another. It opens them as it does a file chosen or dropped there, and says itself
    /// what is wrong with one. Where it goes to another page with a pass, that page is given the next. Where it goes, or
    /// dies, before it has answered for one, the page that comes is given that one again: a pass opened twice is open.
    /// While the page is lost the passes wait.
    private func give() {
        guard page != nil, !web.isLoading, !lost, giving == 0, !goes, let pass = passes.first else { return }
        given += 1
        giving = given
        let nth = given
        let raw = (try? String(contentsOf: pass, encoding: .utf8)) ?? ""
        Task {
            let said = try? await web.callAsyncJavaScript("return await openPass(new Blob([raw])) === true", arguments: ["raw": raw], contentWorld: .page)
            guard nth == giving else { return } // another page has the pass by now
            giving = 0
            guard let went = said as? Bool, went || !web.isLoading else { return } // the next page is given it
            passes.removeFirst()
            goes = went
            give()
        }
    }

    // MARK: the page

    /// The page is the program's, and nothing else is shown here.
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void) {
        if action.shouldPerformDownload { return decisionHandler(.download) }
        let to = action.request.url
        decisionHandler(to?.scheme == "http" && to?.host() == page?.host() && to?.port == page?.port ? .allow : .cancel)
    }

    /// Another page is in the place of the one that had the pass.
    func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) { giving = 0 }
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) { stands() }

    /// The page goes nowhere: all of it is there, or its way elsewhere came to nothing.
    private func stands() {
        goes = false
        give()
    }

    /// Nobody answers where the page is. A load that gives way to another, or is refused because it was sent elsewhere,
    /// has not failed.
    private func fails(_ why: any Error) {
        guard let why = why as? URLError, why.code != .cancelled else { return stands() }
        failed = true
        again()
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError why: any Error) { fails(why) }
    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError why: any Error) { fails(why) }

    /// The engine's process that held the page died.
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        failed = true
        again()
    }

    func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters, initiatedByFrame frame: WKFrameInfo,
                 completionHandler: @escaping @MainActor @Sendable ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        panel.beginSheetModal(for: window) { completionHandler($0 == .OK ? panel.urls : nil) }
    }

    /// A file the page gives a person, such as the pass of somebody they invited. It stays of its kind: a Mac that shows
    /// the kinds of files lets a person take one off the name, and a pass that has lost its own opens on no double click.
    func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) { download.delegate = self }

    func download(_ download: WKDownload, decideDestinationUsing response: URLResponse, suggestedFilename: String,
                  completionHandler: @escaping @MainActor @Sendable (URL?) -> Void) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedFilename
        panel.allowedContentTypes = UTType(filenameExtension: URL(filePath: suggestedFilename).pathExtension).map { [$0] } ?? []
        panel.beginSheetModal(for: window) { answer in
            guard answer == .OK, let url = panel.url else { return completionHandler(nil) }
            try? FileManager.default.removeItem(at: url) // the person was asked whether to replace it
            completionHandler(url)
        }
    }

    // MARK: the menu

    private func menu() -> NSMenu {
        let bar = NSMenu()
        @discardableResult
        func add(_ title: String, _ items: [NSMenuItem]) -> NSMenu {
            let entry = NSMenuItem(), sub = NSMenu(title: title)
            items.forEach(sub.addItem)
            entry.submenu = sub
            bar.addItem(entry)
            return sub
        }
        func item(_ title: String, _ action: Selector, _ key: String = "", _ modifiers: NSEvent.ModifierFlags = .command, to target: AnyObject? = nil) -> NSMenuItem {
            let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
            item.keyEquivalentModifierMask = modifiers
            item.target = target
            return item
        }
        add("Vault Genome", [
            item("About Vault Genome", #selector(NSApplication.orderFrontStandardAboutPanel(_:))), .separator(),
            item("Hide Vault Genome", #selector(NSApplication.hide(_:)), "h"),
            item("Hide Others", #selector(NSApplication.hideOtherApplications(_:)), "h", [.command, .option]),
            item("Show All", #selector(NSApplication.unhideAllApplications(_:))), .separator(),
            item("Quit Vault Genome", #selector(NSApplication.terminate(_:)), "q"),
        ])
        add("File", [
            item("Open Pass…", #selector(openPass), "o", to: self), .separator(),
            item("Close Window", #selector(NSWindow.performClose(_:)), "w"),
        ])
        add("Edit", [
            item("Undo", Selector(("undo:")), "z"), item("Redo", Selector(("redo:")), "z", [.command, .shift]), .separator(),
            item("Cut", #selector(NSText.cut(_:)), "x"), item("Copy", #selector(NSText.copy(_:)), "c"),
            item("Paste", #selector(NSText.paste(_:)), "v"), item("Select All", #selector(NSText.selectAll(_:)), "a"),
        ])
        add("View", [item("Enter Full Screen", #selector(NSWindow.toggleFullScreen(_:)), "f", [.command, .control])])
        NSApp.windowsMenu = add("Window", [
            item("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m"), item("Zoom", #selector(NSWindow.performZoom(_:))),
        ])
        return bar
    }
}

let application = NSApplication.shared
let console = Console()
application.delegate = console
application.setActivationPolicy(.regular)
application.run()
