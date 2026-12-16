import SigningShared
import AppKit
import ServiceManagement
import SwiftUI

@MainActor
final class SigningModel: NSObject, NSApplicationDelegate, NSWindowDelegate, ObservableObject {
    @Published private(set) var status = ServiceStatus("starting", message: "正在连接服务") {
        didSet {
            if sshStatus?.editor?.session != oldValue.login?.editor?.session || state != "ready" { closeHostEditor() }
            hostEditor?.standardWindowButton(.closeButton)?.isEnabled = sshStatus?.savingHosts != true
            if state != oldValue.state { updateStatusIcon() }
            signingMenu.refresh()
        }
    }
    var state: String { status.state }
    var sshStatus: LoginStatus? { status.login }
    private var token: String { status.token }
    private var serial: Int { Int(status.serial ?? 0) }
    private(set) var loginStatus = SMAppService.mainApp.status
    private(set) var managesGit = UserDefaults.standard.bool(forKey: "manageGitSigning")
    @Published private(set) var sshSettings: LoginSettings = {
        guard let data = UserDefaults.standard.data(forKey: "sshLoginSettings"),
              let settings = try? JSONDecoder().decode(LoginSettings.self, from: data) else { return LoginSettings() }
        return settings
    }()
    private var hostEditor: NSWindow?
    private var statusItem: NSStatusItem?
    private(set) lazy var signingMenu = SigningMenu(model: self)
    private var sealingKey: SecKey?
    private var process: Process?
    private var control: FileHandle?
    private var pinPanel: PINPanel?
    private var errorOutput = ""
    private var quitting = false
    private let writer = DispatchQueue(label: "YubiKeyCodeSign.control")

    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.behavior = .terminationOnRemoval
        item.menu = signingMenu.menu
        statusItem = item
        updateStatusIcon()
        start()
    }

    private func updateStatusIcon() {
        statusItem?.button?.image = NSImage(systemSymbolName: state == "ready" ? "key.fill" : "key",
                                           accessibilityDescription: "YubiKeyCodeSign")
    }

    func start() {
        guard process == nil else { return }
        guard let executable = Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("yksign-agent"),
              FileManager.default.isExecutableFile(atPath: executable.path) else {
            status = ServiceStatus("error", message: "应用内的签名服务不完整，请从安装映像重新复制应用。")
            return
        }
        let task = Process()
        let out = Pipe()
        let input = Pipe()
        task.executableURL = executable
        task.arguments = ["--parent", String(getpid())] + (managesGit ? ["--manage-git"] : [])
        task.standardOutput = out
        task.standardInput = input
        task.standardError = FileHandle.nullDevice
        do { try task.run() }
        catch {
            status = ServiceStatus("error", message: "启动签名服务失败：\(error.localizedDescription)")
            return
        }
        status = ServiceStatus("starting", message: "正在连接服务")
        process = task
        control = input.fileHandleForWriting
        if sshSettings.enabled { send(.configureLogin) }
        errorOutput = ""
        Task { [weak self] in
            do {
                for try await line in out.fileHandleForReading.bytes.lines {
                    guard let self, self.process === task else { return }
                    self.update(line)
                }
            } catch { /* The service can close its output on exit. */ }
            guard let self, self.process === task else { return }
            task.waitUntilExit()
            self.closePanel()
            self.process = nil
            self.control = nil
            self.status = ServiceStatus("error", message: self.errorOutput.isEmpty ? "签名服务已退出" : self.errorOutput,
                                        gitError: self.status.gitError)
            let cleaned = self.cleanAbandonedSession(reportError: self.quitting)
            if self.quitting {
                self.quitting = false
                NSApp.reply(toApplicationShouldTerminate: cleaned)
            }
        }
    }

    func update(_ line: String) {
        guard let event = try? JSONDecoder().decode(ServiceStatus.self, from: Data(line.utf8)) else { return }
        if token != event.token || event.state != "pin" { closePanel() }
        status = event
        sealingKey = event.sealingKey.flatMap { try? PINEnvelope.publicKey($0) }
        if state == "error" { errorOutput = event.message }
        if state == "pin" && event.prompt { askForPIN() }
    }

    func send(_ operation: Control.Operation, sealedPIN: Data? = nil, slot: KeySlot? = nil, fingerprint: String? = nil,
              loginHostEdit: LoginHostEdit? = nil) {
        if operation == .lock { closeHostEditor() }
        let command = Control(operation, token: token, sealedPIN: sealedPIN,
                              loginSettings: operation == .configureLogin ? sshSettings : nil,
                              slot: slot, fingerprint: fingerprint, loginHostEdit: loginHostEdit)
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        guard let control,
              var message = try? encoder.encode(command) else { return }
        message.append(10)
        let frame = message
        writer.async { try? control.write(contentsOf: frame) }
    }

    private func closePanel() {
        pinPanel?.dismissPanel()
        pinPanel = nil
    }

    func askForPIN() {
        guard state == "pin", !token.isEmpty, let sealingKey else { return }
        if let panel = pinPanel, panel.token == token { panel.show(); return }
        closePanel()
        let expected = token
        pinPanel = PINPanel(token: expected, serial: serial, sealingKey: sealingKey) { [weak self] ciphertext in
            guard let self, self.token == expected, self.state == "pin" else { return }
            self.send(.unlock, sealedPIN: ciphertext)
        }
        pinPanel?.show()
    }

    func pair() {
        guard state == "candidate", let certificate = status.certificate else { return }
        let expected = token
        let alert = NSAlert()
        alert.messageText = status.paired ? "替换已配对的 YubiKey？" : "配对此 YubiKey？"
        alert.informativeText = """
        序列号 \(serial)
        设备证书指纹（SHA-256）
        \(certificate)

        解锁后，可在“Git 签名”和“SSH 登录”中分别配对所需的密钥。
        """
        alert.addButton(withTitle: "配对")
        alert.addButton(withTitle: "取消")
        NSApp.activate(ignoringOtherApps: true)
        if alert.runModal() == .alertFirstButtonReturn && expected == token { send(.pair) }
    }

    func setManagesGit(_ enabled: Bool) {
        guard managesGit != enabled else { return }
        managesGit = enabled
        signingMenu.refresh()
        UserDefaults.standard.set(managesGit, forKey: "manageGitSigning")
        send(managesGit ? .enableGit : .disableGit)
    }

    func setSSH(_ settings: LoginSettings) {
        guard settings != sshSettings,
              let data = try? JSONEncoder().encode(settings) else { return }
        closeHostEditor()
        sshSettings = settings
        signingMenu.refresh()
        UserDefaults.standard.set(data, forKey: "sshLoginSettings")
        send(.configureLogin)
    }

    var canEditSSHHosts: Bool {
        state == "ready" && sshSettings.enabled && status.ssh?.pairedKey != nil && sshStatus?.editor != nil
    }

    private func closeHostEditor() {
        hostEditor?.close()
        hostEditor = nil
    }

    func windowWillClose(_ notification: Notification) {
        if notification.object as? NSWindow === hostEditor { hostEditor = nil }
    }

    func editSSHHosts() {
        guard canEditSSHHosts, let edit = sshStatus?.editor else { return }
        NSApp.activate(ignoringOtherApps: true)
        if let window = hostEditor, window.isVisible { window.makeKeyAndOrderFront(nil); return }
        let editor = SSHHostEditor(text: edit.text, model: self) { [weak self] text in
            guard let self, self.canEditSSHHosts, self.sshStatus?.editor?.session == edit.session,
                  self.sshStatus?.savingHosts != true else { return }
            if let text {
                self.send(.setLoginHosts, loginHostEdit: LoginHostEdit(session: edit.session, text: text))
            } else { self.closeHostEditor() }
        }
        let window = NSWindow(contentViewController: NSHostingController(rootView: editor))
        window.title = "SSH 服务器白名单"
        window.styleMask = [.titled, .closable]
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()
        hostEditor = window
        window.makeKeyAndOrderFront(nil)
    }

    func pairKey(_ slot: KeySlot) {
        guard state == "ready", case .unpaired(let key) = status[slot] else { return }
        let fingerprint = LoginSettings.fingerprint(key)
        let expected = token
        let alert = NSAlert()
        let detail: String
        switch slot {
        case .git:
            alert.messageText = "允许此 9E 密钥用于 Git 签名？"
            detail = "配对会替换之前的 Git 签名密钥记录。解锁并开启接管后，本机进程可请求 Git 签名，无需再次确认。"
        case .login:
            alert.messageText = "允许此 9A 密钥用于 SSH 登录？"
            detail = "配对会替换之前的登录密钥记录。解锁并开启接管后，系统 SSH 可为白名单中的主机请求登录签名，无需再次确认。更换 9A 后需重新核对白名单。"
        }
        alert.informativeText = "YubiKey \(serial) · \(slot.rawValue) 公钥指纹\n\(fingerprint)\n\n\(detail)"
        alert.addButton(withTitle: "配对")
        alert.addButton(withTitle: "取消")
        NSApp.activate(ignoringOtherApps: true)
        if alert.runModal() == .alertFirstButtonReturn, expected == token, status[slot] == .unpaired(key) {
            send(.pairKey, slot: slot, fingerprint: fingerprint)
        }
    }

    func showSigningHistory() {
        let events = SigningHistory.recent(in: SigningHistory.runtime).reversed()
        let alert = NSAlert()
        alert.messageText = "最近 Git 签名记录"
        if events.isEmpty {
            alert.informativeText = "暂无可读取的签名记录。使用此版本的 Helper 提交后可在这里查看。"
        } else {
            alert.informativeText = "最近 \(events.count) 条，最新在上。转交记录表示已选择原 SSH 签名程序。"
            let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 465, height: 220))
            scroll.hasVerticalScroller = true
            let text = NSTextView(frame: scroll.contentView.bounds)
            text.isEditable = false
            text.isVerticallyResizable = true
            text.textContainer?.widthTracksTextView = true
            text.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
            text.string = events.map(\.description).joined(separator: "\n\n")
            scroll.documentView = text
            alert.accessoryView = scroll
        }
        alert.addButton(withTitle: "关闭")
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }

    func toggleLogin() {
        do {
            if loginStatus == .enabled { try SMAppService.mainApp.unregister() }
            else if loginStatus == .requiresApproval { SMAppService.openSystemSettingsLoginItems() }
            else { try SMAppService.mainApp.register() }
        } catch {
            let alert = NSAlert(error: error)
            alert.runModal()
        }
        loginStatus = SMAppService.mainApp.status
    }

    private func cleanAbandonedSession(reportError: Bool) -> Bool {
        do {
            _ = try GitSigningConfiguration().recoverIfAbandoned()
            return true
        } catch {
            status.gitError = error.localizedDescription
            if reportError {
                let alert = NSAlert(error: error)
                alert.messageText = "Git 签名配置清理失败"
                alert.runModal()
            }
            return false
        }
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        closePanel()
        closeHostEditor()
        guard !quitting else { return .terminateLater }
        guard process != nil else { return cleanAbandonedSession(reportError: true) ? .terminateNow : .terminateCancel }
        quitting = true
        // EOF lets the owner withdraw its include before releasing agent.lock.
        do { try control?.close() }
        catch {
            quitting = false
            NSAlert(error: error).runModal()
            return .terminateCancel
        }
        return .terminateLater
    }
}

@main
struct YubiKeyCodeSignApp: App {
    @NSApplicationDelegateAdaptor(SigningModel.self) private var model

    var body: some Scene {
        // Keep SwiftUI's standard edit commands for the host editor.
        Settings { EmptyView() }
            .commands { CommandGroup(replacing: .appSettings) {} }
    }
}
