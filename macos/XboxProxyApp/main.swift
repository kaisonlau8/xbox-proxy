import Cocoa
import WebKit

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate {
    private var mainWindow: NSWindow?
    private var webView: WKWebView?
    private var statusItem: NSStatusItem?

    private var menuStatusMihomo: NSMenuItem?
    private var menuStatusGateway: NSMenuItem?
    private var menuStatusXbox: NSMenuItem?

    private var backendProcess: Process?
    private var backendRestartCount = 0
    private var isQuitting = false
    private var pollTimer: Timer?
    private var hasLoadedConsole = false
    private var launchInBackground = false

    private lazy var dataDirURL: URL = {
        if let env = ProcessInfo.processInfo.environment["XBOX_PROXY_DATA_DIR"], !env.trimmingCharacters(in: .whitespaces).isEmpty {
            return URL(fileURLWithPath: (env as NSString).expandingTildeInPath)
        }
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return appSupport.appendingPathComponent("xbox-proxy", isDirectory: true)
    }()

    private var consoleHost = "127.0.0.1"
    private var consolePort = 9640

    private var consoleURL: URL {
        URL(string: "http://\(consoleHost):\(consolePort)/")!
    }

    private var statusAPIURL: URL {
        URL(string: "http://\(consoleHost):\(consolePort)/api/status")!
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        launchInBackground = CommandLine.arguments.contains("--background")
        loadEndpointConfig()
        setupMainMenu()
        setupStatusBar()

        if launchInBackground {
            NSApp.setActivationPolicy(.accessory)
        } else {
            NSApp.setActivationPolicy(.regular)
            ensureWindowAndShow(activate: true)
        }

        ensureBackendRunning()
        startStatusPolling()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        NSApp.setActivationPolicy(.regular)
        ensureWindowAndShow(activate: true)
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        isQuitting = true
        pollTimer?.invalidate()
        pollTimer = nil
        if let proc = backendProcess, proc.isRunning {
            proc.terminate()
        }
    }

    // MARK: - Config & Backend Supervision

    private func loadEndpointConfig() {
        let cfgURL = dataDirURL.appendingPathComponent("config.local.json")
        guard let data = try? Data(contentsOf: cfgURL),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return
        }
        if let host = obj["listen_host"] as? String, !host.isEmpty {
            consoleHost = host
        }
        if let port = obj["listen_port"] as? Int, port > 0 && port <= 65535 {
            consolePort = port
        }
    }

    private func ensureBackendRunning() {
        checkBackendHealth { [weak self] healthy in
            guard let self = self else { return }
            if healthy {
                self.loadConsoleIfNeeded()
            } else {
                self.spawnBundledBackend()
                self.waitForBackendReady(attemptsRemaining: 40)
            }
        }
    }

    private func checkBackendHealth(completion: @escaping (Bool) -> Void) {
        var req = URLRequest(url: statusAPIURL)
        req.timeoutInterval = 1.5
        URLSession.shared.dataTask(with: req) { _, resp, err in
            let ok = (err == nil) && ((resp as? HTTPURLResponse)?.statusCode == 200)
            DispatchQueue.main.async {
                completion(ok)
            }
        }.resume()
    }

    private func waitForBackendReady(attemptsRemaining: Int) {
        guard !isQuitting else { return }
        checkBackendHealth { [weak self] healthy in
            guard let self = self else { return }
            if healthy {
                self.loadConsoleIfNeeded()
                self.refreshStatusBar()
            } else if attemptsRemaining > 0 {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
                    self.waitForBackendReady(attemptsRemaining: attemptsRemaining - 1)
                }
            }
        }
    }

    private func resolveBundledBackend() -> (python: String, backendRoot: String)? {
        let fm = FileManager.default
        if let resURL = Bundle.main.resourceURL {
            let backendRoot = resURL.appendingPathComponent("backend", isDirectory: true)
            let pkgDir = backendRoot.appendingPathComponent("xbox_proxy", isDirectory: true)
            if fm.fileExists(atPath: pkgDir.path) {
                let candidates = [
                    resURL.appendingPathComponent("python/bin/python3").path,
                    resURL.appendingPathComponent("venv/bin/python3").path,
                    "/opt/homebrew/bin/python3",
                    "/usr/local/bin/python3",
                    "/usr/bin/python3",
                ]
                for py in candidates where fm.isExecutableFile(atPath: py) {
                    return (py, backendRoot.path)
                }
            }
        }
        return nil
    }

    private func spawnBundledBackend() {
        guard backendProcess == nil || !(backendProcess?.isRunning ?? false) else { return }
        guard let resolved = resolveBundledBackend() else { return }

        try? FileManager.default.createDirectory(at: dataDirURL, withIntermediateDirectories: true)
        let logURL = dataDirURL.appendingPathComponent("server.log")
        if !FileManager.default.fileExists(atPath: logURL.path) {
            FileManager.default.createFile(atPath: logURL.path, contents: nil)
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: resolved.python)
        proc.arguments = ["-B", "-m", "xbox_proxy", "serve", "--host", consoleHost, "--port", String(consolePort)]
        proc.currentDirectoryURL = URL(fileURLWithPath: resolved.backendRoot)

        var env = ProcessInfo.processInfo.environment
        env["PYTHONPATH"] = resolved.backendRoot
        env["XBOX_PROXY_DATA_DIR"] = dataDirURL.path
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONUNBUFFERED"] = "1"
        env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        proc.environment = env

        if let logHandle = try? FileHandle(forWritingTo: logURL) {
            logHandle.seekToEndOfFile()
            proc.standardOutput = logHandle
            proc.standardError = logHandle
        }

        proc.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async {
                guard let self = self, !self.isQuitting else { return }
                self.backendProcess = nil
                self.checkBackendHealth { stillUp in
                    if stillUp { return }
                    guard self.backendRestartCount < 5 else { return }
                    self.backendRestartCount += 1
                    DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                        self.ensureBackendRunning()
                    }
                }
            }
        }

        do {
            try proc.run()
            backendProcess = proc
        } catch {
            backendProcess = nil
        }
    }

    // MARK: - Window & Browser Wrapper

    private func ensureWindowAndShow(activate: Bool) {
        if mainWindow == nil {
            let rect = NSRect(x: 0, y: 0, width: 1280, height: 840)
            let window = NSWindow(
                contentRect: rect,
                styleMask: [.titled, .closable, .miniaturizable, .resizable],
                backing: .buffered,
                defer: false
            )
            window.title = "Xbox Proxy — 双栈旁路由控制台"
            window.minSize = NSSize(width: 960, height: 640)
            window.center()
            window.setFrameAutosaveName("XboxProxyMainWindow")
            window.isReleasedWhenClosed = false
            window.delegate = self

            let config = WKWebViewConfiguration()
            config.websiteDataStore = .default()
            let wv = WKWebView(frame: rect, configuration: config)
            wv.navigationDelegate = self
            wv.uiDelegate = self
            wv.allowsBackForwardNavigationGestures = false
            window.contentView = wv

            self.mainWindow = window
            self.webView = wv

            loadSplashHTML()
            checkBackendHealth { [weak self] healthy in
                if healthy {
                    self?.loadConsoleIfNeeded()
                }
            }
        }

        mainWindow?.makeKeyAndOrderFront(nil)
        if activate {
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    private func loadSplashHTML() {
        let html = """
        <!doctype html>
        <html lang="zh-CN"><head><meta charset="utf-8"><meta name="color-scheme" content="light dark">
        <style>
          body { margin:0; height:100vh; display:flex; align-items:center; justify-content:center;
                 font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text",sans-serif;
                 background:#0d1411; color:#e5f2ea; }
          @media (prefers-color-scheme: light) { body { background:#f5f8f6; color:#112018; } }
          .card { text-align:center; padding:28px 36px; border-radius:16px; }
          .dot { width:14px; height:14px; border-radius:50%; background:#16c65a; margin:0 auto 14px;
                 box-shadow:0 0 18px rgba(22,198,90,0.65); animation:pulse 1.2s ease-in-out infinite; }
          @keyframes pulse { 0%,100% { transform:scale(0.9); opacity:0.7; } 50% { transform:scale(1.15); opacity:1; } }
          h2 { margin:0 0 6px; font-size:18px; font-weight:600; }
          p { margin:0; font-size:13px; opacity:0.7; }
        </style></head>
        <body><div class="card"><div class="dot"></div><h2>Xbox Proxy</h2><p>正在连接本地双栈控制台 (127.0.0.1:\(consolePort))…</p></div></body></html>
        """
        webView?.loadHTMLString(html, baseURL: nil)
    }

    private func loadConsoleIfNeeded(force: Bool = false) {
        guard let wv = webView else { return }
        if !hasLoadedConsole || force {
            hasLoadedConsole = true
            wv.load(URLRequest(url: consoleURL, cachePolicy: .reloadIgnoringLocalCacheData))
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        return false
    }

    // MARK: - WKNavigationDelegate & WKUIDelegate

    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        if let url = navigationAction.request.url,
           let host = url.host,
           host != consoleHost && host != "localhost" && host != "127.0.0.1" {
            NSWorkspace.shared.open(url)
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for navigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        if let url = navigationAction.request.url {
            NSWorkspace.shared.open(url)
        }
        return nil
    }

    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        let alert = NSAlert()
        alert.messageText = "Xbox Proxy"
        alert.informativeText = message
        alert.addButton(withTitle: "好")
        alert.runModal()
        completionHandler()
    }

    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        let alert = NSAlert()
        alert.messageText = "Xbox Proxy"
        alert.informativeText = message
        alert.addButton(withTitle: "确定")
        alert.addButton(withTitle: "取消")
        completionHandler(alert.runModal() == .alertFirstButtonReturn)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        hasLoadedConsole = false
        loadSplashHTML()
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            self?.ensureBackendRunning()
        }
    }

    // MARK: - Native Menu Bar & Status Item

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        // App menu
        let appItem = NSMenuItem()
        let appMenu = NSMenu(title: "Xbox Proxy")
        appMenu.addItem(withTitle: "关于 Xbox Proxy", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "隐藏 Xbox Proxy", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出 Xbox Proxy", action: #selector(quitApp), keyEquivalent: "q")
        appItem.submenu = appMenu
        mainMenu.addItem(appItem)

        // Edit menu (enables Cmd+C/V/X/A/Z in WKWebView inputs)
        let editItem = NSMenuItem()
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu
        mainMenu.addItem(editItem)

        // View menu
        let viewItem = NSMenuItem()
        let viewMenu = NSMenu(title: "显示")
        viewMenu.addItem(withTitle: "刷新控制台", action: #selector(reloadConsole), keyEquivalent: "r")
        viewMenu.addItem(withTitle: "在默认浏览器中打开", action: #selector(openInBrowser), keyEquivalent: "b")
        viewItem.submenu = viewMenu
        mainMenu.addItem(viewItem)

        // Window menu
        let winItem = NSMenuItem()
        let winMenu = NSMenu(title: "窗口")
        winMenu.addItem(withTitle: "关闭窗口（最小化到菜单栏）", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winMenu.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        winItem.submenu = winMenu
        mainMenu.addItem(winItem)

        NSApp.mainMenu = mainMenu
    }

    private func setupStatusBar() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let btn = item.button {
            if let img = NSImage(systemSymbolName: "gamecontroller.fill", accessibilityDescription: "Xbox Proxy") {
                img.isTemplate = true
                btn.image = img
            } else {
                btn.title = "XP"
            }
            btn.toolTip = "Xbox Proxy — 双栈旁路由网关"
        }

        let menu = NSMenu()
        menu.addItem(withTitle: "打开控制台窗口", action: #selector(openWindow), keyEquivalent: "")
        menu.addItem(withTitle: "在默认浏览器中打开", action: #selector(openInBrowser), keyEquivalent: "")
        menu.addItem(.separator())

        let mihomoItem = NSMenuItem(title: "Mihomo: 检测中…", action: nil, keyEquivalent: "")
        mihomoItem.isEnabled = false
        menu.addItem(mihomoItem)
        menuStatusMihomo = mihomoItem

        let gwItem = NSMenuItem(title: "双栈网关: 检测中…", action: nil, keyEquivalent: "")
        gwItem.isEnabled = false
        menu.addItem(gwItem)
        menuStatusGateway = gwItem

        let xboxItem = NSMenuItem(title: "Xbox: 检测中…", action: nil, keyEquivalent: "")
        xboxItem.isEnabled = false
        menu.addItem(xboxItem)
        menuStatusXbox = xboxItem

        menu.addItem(.separator())
        menu.addItem(withTitle: "启动双栈网关", action: #selector(triggerGatewayUp), keyEquivalent: "")
        menu.addItem(withTitle: "停止并回滚", action: #selector(triggerGatewayDown), keyEquivalent: "")
        menu.addItem(withTitle: "同步 Clash 规则", action: #selector(triggerClashApply), keyEquivalent: "")
        menu.addItem(.separator())
        menu.addItem(withTitle: "退出 Xbox Proxy", action: #selector(quitApp), keyEquivalent: "q")

        item.menu = menu
        statusItem = item
    }

    private func startStatusPolling() {
        refreshStatusBar()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 5.0, repeats: true) { [weak self] _ in
            self?.refreshStatusBar()
        }
    }

    private func refreshStatusBar() {
        var req = URLRequest(url: statusAPIURL)
        req.timeoutInterval = 2.0
        URLSession.shared.dataTask(with: req) { [weak self] data, resp, err in
            guard let self = self else { return }
            guard err == nil,
                  (resp as? HTTPURLResponse)?.statusCode == 200,
                  let data = data,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                DispatchQueue.main.async {
                    self.menuStatusMihomo?.title = "控制台服务: 未连接"
                    self.menuStatusGateway?.title = "双栈网关: 等待服务启动"
                    self.menuStatusXbox?.title = "Xbox: --"
                }
                return
            }

            let clash = json["clash"] as? [String: Any] ?? [:]
            let net = json["network"] as? [String: Any] ?? [:]
            let ra = json["ra_daemon"] as? [String: Any] ?? [:]
            let cfg = json["config"] as? [String: Any] ?? [:]

            let connected = (clash["connected"] as? Bool) ?? false
            let tunOn = (clash["tun_enabled"] as? Bool) ?? false
            let node = (clash["xbox_group_now"] as? String) ?? "--"
            let v4Fwd = (net["ipv4_forwarding"] as? Bool) ?? false
            let raRun = (ra["running"] as? Bool) ?? false
            let ulaRoute = (net["ula_route_active"] as? Bool) ?? false
            let ndpOk = (net["xbox_ndp_present"] as? Bool) ?? false
            let xboxIp = (cfg["xbox_ip"] as? String) ?? "--"

            DispatchQueue.main.async {
                if connected && tunOn {
                    self.menuStatusMihomo?.title = "Mihomo TUN: 正常 · \(node)"
                } else if connected {
                    self.menuStatusMihomo?.title = "Mihomo: 已连接 (TUN 未开)"
                } else {
                    self.menuStatusMihomo?.title = "Mihomo: 未连接"
                }

                if v4Fwd && raRun && ulaRoute {
                    self.menuStatusGateway?.title = "双栈网关: 运行中 (IPv4 + IPv6)"
                } else if v4Fwd || raRun {
                    self.menuStatusGateway?.title = "双栈网关: 部分就绪 (v4:\(v4Fwd ? "开" : "关") RA:\(raRun ? "开" : "关"))"
                } else {
                    self.menuStatusGateway?.title = "双栈网关: 未运行"
                }

                self.menuStatusXbox?.title = "Xbox: \(xboxIp) · IPv6 NDP: \(ndpOk ? "就绪" : "等待")"
                self.loadConsoleIfNeeded()
            }
        }.resume()
    }

    private func postAPI(_ path: String) {
        guard let url = URL(string: "http://\(consoleHost):\(consolePort)\(path)") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = "{}".data(using: .utf8)
        req.timeoutInterval = 95
        URLSession.shared.dataTask(with: req) { [weak self] _, _, _ in
            DispatchQueue.main.async {
                self?.refreshStatusBar()
                self?.webView?.reload()
            }
        }.resume()
    }

    // MARK: - Actions

    @objc private func openWindow() {
        NSApp.setActivationPolicy(.regular)
        ensureWindowAndShow(activate: true)
    }

    @objc private func reloadConsole() {
        loadConsoleIfNeeded(force: true)
    }

    @objc private func openInBrowser() {
        NSWorkspace.shared.open(consoleURL)
    }

    @objc private func triggerGatewayUp() {
        postAPI("/api/gateway/up")
    }

    @objc private func triggerGatewayDown() {
        postAPI("/api/gateway/down")
    }

    @objc private func triggerClashApply() {
        postAPI("/api/clash/apply")
    }

    @objc private func quitApp() {
        isQuitting = true
        NSApp.terminate(nil)
    }
}

@main
enum XboxProxyMain {
    static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.run()
    }
}
