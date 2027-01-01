import SigningShared
import AppKit
import LocalAuthentication
import ServiceManagement
import SwiftUI

extension GitSettings {
    init(defaults: UserDefaults) {
        self.init(enabled: defaults.bool(forKey: "manageGitSigning"))
        if defaults.object(forKey: "allowLockedGitSigning") != nil {
            allowLocked = defaults.bool(forKey: "allowLockedGitSigning")
        }
    }

    func save(to defaults: UserDefaults) {
        defaults.set(enabled, forKey: "manageGitSigning")
        defaults.set(allowLocked, forKey: "allowLockedGitSigning")
    }
}

@MainActor
final class SigningModel: NSObject, NSApplicationDelegate, NSWindowDelegate, ObservableObject {
    @Published private(set) var status = ServiceStatus("starting", message: "正在连接服务") {
        didSet {
            if let check = ownerCheck, !status.canApply(check.command) { cancelOwnerCheck() }
            if token != oldValue.token || !status.consoleUnlocked || (oldValue.state == "ready" && state != "ready") {
                menuPanel.closeAll()
            }
            if token != oldValue.token || !canEditBindings || status.bindings != oldValue.bindings {
                bindingEditor?.close()
            }
            if sshStatus?.editor?.session != oldValue.login?.editor?.session || !canEditSSHHosts { hostEditor?.close() }
            if token != oldValue.token || !canEditGitApps {
                pendingGitAppSave = nil
                gitAppEditor?.close()
            } else if let pendingGitAppSave, status.gitApps?.requestID == pendingGitAppSave {
                self.pendingGitAppSave = nil
                if status.gitApps?.error == nil { gitAppEditor?.close() }
                else { gitAppEditor?.standardWindowButton(.closeButton)?.isEnabled = true }
            }
            bindingEditor?.standardWindowButton(.closeButton)?.isEnabled = !status.savingBindings
            hostEditor?.standardWindowButton(.closeButton)?.isEnabled = sshStatus?.savingHosts != true
            if status.keySymbolName != oldValue.keySymbolName { updateStatusIcon() }
        }
    }
    var state: String { status.state }
    var sshStatus: LoginStatus? { status.login }
    private var token: String { status.token }
    private var serial: Int { Int(status.serial ?? 0) }
    @Published private(set) var loginStatus = SMAppService.mainApp.status
    @Published private(set) var gitSettings = GitSettings(defaults: .standard)
    @Published private(set) var sshSettings: LoginSettings = {
        guard let data = UserDefaults.standard.data(forKey: "sshLoginSettings"),
              let settings = try? JSONDecoder().decode(LoginSettings.self, from: data) else { return LoginSettings() }
        return settings
    }()
    private var bindingEditor: NSWindow?
    @Published private var hostEditor: NSWindow?
    private var gitAppEditor: NSWindow?
    @Published private var pendingGitAppSave: UUID?
    var savingGitApps: Bool { pendingGitAppSave != nil }
    private var statusItem: NSStatusItem?
    let menuPanel = MenuPanel()
    @Published private var ownerCheck: (command: Control, context: LAContext)?
    var authenticating: Bool { ownerCheck != nil }
    private var process: Process?
    private var control: FileHandle?
    private var pinPanel: PINPanel?
    private var errorOutput = ""
    private var quitting = false
    private let writer = DispatchQueue(label: "YubiKeyCodeSign.control")

    func applicationDidFinishLaunching(_ notification: Notification) {
        signal(SIGPIPE, SIG_IGN)
        DispatchQueue.global(qos: .utility).async { SigningHistory.current.migrateGit() }
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.behavior = .terminationOnRemoval
        item.button?.target = self
        item.button?.action = #selector(toggleMenu(_:))
        item.button?.sendAction(on: [.leftMouseDown, .rightMouseDown])
        statusItem = item
        updateStatusIcon()
        start()
    }

    private func updateStatusIcon() {
        statusItem?.button?.image = NSImage(systemSymbolName: status.keySymbolName,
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
        task.arguments = ["--parent", String(getpid())]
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
        if gitSettings.enabled { send(.configureGit) }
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
        let didPair = state == "candidate" && event.state == "ready"
        if token != event.token || pinPanel?.id != event.interaction?.id || !event.consoleUnlocked || event.state != "ready" {
            closePanel()
        }
        status = event
        if state == "error" { errorOutput = event.message }
        guard !quitting, state == "ready", status.consoleUnlocked else { return }
        if didPair { editBindings(usingCurrentScan: true) }
        if pinPanel == nil { presentInteraction() }
    }

    func send(_ operation: Control.Operation, sealedPIN: Data? = nil, purpose: KeyPurpose? = nil,
              loginHostEdit: LoginHostEdit? = nil, gitAppEdit: GitAppEdit? = nil,
              bindings: KeyBindings? = nil, requestID: UUID? = nil) {
        let command = Control(operation, token: token, sealedPIN: sealedPIN,
                              gitSettings: operation == .configureGit ? gitSettings : nil,
                              loginSettings: operation == .configureLogin ? sshSettings : nil,
                              purpose: purpose, loginHostEdit: loginHostEdit, gitAppEdit: gitAppEdit,
                              bindings: bindings, requestID: requestID)
        if operation == .bind || operation == .setLoginHosts || operation == .setGitApps || operation == .pair {
            guard !authenticating, status.canApply(command) else { return }
            if let reason = status.ownerAuthenticationReason(for: command) {
                verifyOwner(for: command, reason: reason)
                return
            }
        }
        write(command)
    }

    // A new macOS authorization covers only this edit, on the same device, inventory or host session.
    private func verifyOwner(for command: Control, reason: String) {
        let context = LAContext()
        ownerCheck = (command, context)
        Task { [weak self] in
            do {
                let accepted = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
                guard let self, self.ownerCheck?.context === context else { return }
                self.cancelOwnerCheck()
                if accepted, self.status.canApply(command) { self.write(command) }
            } catch {
                guard let self, self.ownerCheck?.context === context else { return }
                self.cancelOwnerCheck()
                guard (error as? LAError)?.code != .userCancel else { return }
                let alert = NSAlert(error: error)
                alert.messageText = "未通过 Mac 身份验证，未保存更改"
                alert.runModal()
            }
        }
    }

    private func cancelOwnerCheck() {
        ownerCheck?.context.invalidate()
        ownerCheck = nil
    }

    private func write(_ command: Control) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        guard let control,
              var message = try? encoder.encode(command) else { return }
        if command.op == .setGitApps, let requestID = command.requestID {
            guard message.count <= Control.maxFrame else {
                let alert = NSAlert()
                alert.messageText = "本次更改过多，请分几次保存应用白名单。"
                alert.runModal()
                return
            }
            pendingGitAppSave = requestID
            gitAppEditor?.standardWindowButton(.closeButton)?.isEnabled = false
        }
        message.append(10)
        let frame = message
        writer.async { try? control.write(contentsOf: frame) }
    }

    private func closePanel() {
        pinPanel?.dismissPanel()
        pinPanel = nil
    }

    func enterPIN() {
        guard !quitting, status.canEnterPIN else { return }
        if let request = status.interaction {
            if pinPanel?.id == request.id { pinPanel?.show() }
            else { presentInteraction() }
        } else {
            send(.authorize)
        }
    }

    private func presentInteraction() {
        guard let request = status.interaction else { return }
        let expected = token
        do {
            // Retain a closed panel until the service acknowledges its ID. A status
            // change for the other purpose must never reopen a submitted prompt.
            pinPanel = try PINPanel(status) { [weak self] ciphertext in
                guard let self, self.token == expected, self.status.interaction?.id == request.id else { return }
                self.send(ciphertext == nil ? .cancelInteraction : .providePIN,
                          sealedPIN: ciphertext, requestID: request.id)
            }
            if request.sealingKey == nil, let purpose = request.purpose, status.bindings[purpose]?.touch == .cached {
                // A cached touch can finish before the user needs a reminder.
                DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(200)) { [weak self] in
                    guard let self, self.pinPanel?.id == request.id else { return }
                    self.pinPanel?.show()
                }
            } else { pinPanel?.show() }
        } catch {
            send(.cancelInteraction, requestID: request.id)
        }
    }

    func pair() {
        guard state == "candidate", status.consoleUnlocked, let certificate = status.certificate else { return }
        let expected = token
        let alert = NSAlert()
        alert.messageText = status.paired ? "替换已配对的 YubiKey？" : "配对此 YubiKey？"
        alert.informativeText = """
        序列号 \(serial)
        设备证书指纹（SHA-256）
        \(certificate)

        \(status.paired ? "配对会替换原设备及其密钥绑定。" : "")配对后可分别为 Git 签名和 SSH 登录选择密钥。
        """
        alert.addButton(withTitle: "配对")
        alert.addButton(withTitle: "取消")
        NSApp.activate(ignoringOtherApps: true)
        if alert.runModal() == .alertFirstButtonReturn && expected == token { send(.pair) }
    }

    func setGit(_ settings: GitSettings) {
        guard settings != gitSettings else { return }
        gitSettings = settings
        settings.save(to: .standard)
        send(.configureGit)
    }

    @objc private func toggleMenu(_ button: NSStatusBarButton) {
        guard !quitting, status.consoleUnlocked else { return }
        refreshLoginStatus()
        menuPanel.toggle(for: self, relativeTo: button)
    }

    func setSSH(_ settings: LoginSettings) {
        guard settings != sshSettings,
              let data = try? JSONEncoder().encode(settings) else { return }
        hostEditor?.close()
        sshSettings = settings
        UserDefaults.standard.set(data, forKey: "sshLoginSettings")
        send(.configureLogin)
    }

    var canEditSSHHosts: Bool {
        canEditBindings && sshSettings.enabled && status.ssh?.pairedKey != nil && sshStatus?.editor != nil
    }

    var canChangeSSHScope: Bool {
        canEditSSHHosts && hostEditor == nil && !authenticating && !status.savingBindings && sshStatus?.savingHosts != true
    }

    func setSSHScope(_ scope: LoginHostScope, for edit: LoginHostEdit) {
        guard canChangeSSHScope, sshStatus?.editor == edit, scope != edit.scope else { return }
        // This preference only dismisses the first-use notice. Every change
        // still needs a signed policy from the service.
        let notice = "acknowledgedAllSSHHostsNotice"
        if scope == .all, !UserDefaults.standard.bool(forKey: notice) {
            let alert = NSAlert()
            alert.messageText = "用 YubiKey 登录全部主机？"
            alert.informativeText = """
            接管后，SSH 可能向不同服务器提供同一把登录公钥，只尝试公钥认证。需要 1Password、密码或交互式验证的主机可能无法登录。

            现有名单会保留，重新开启“仅允许指定主机”即可恢复限制。
            """
            alert.addButton(withTitle: "取消")
            alert.addButton(withTitle: "接管全部主机")
            NSApp.activate(ignoringOtherApps: true)
            guard alert.runModal() == .alertSecondButtonReturn, canChangeSSHScope, sshStatus?.editor == edit else { return }
            UserDefaults.standard.set(true, forKey: notice)
        }
        var next = edit
        next.scope = scope
        send(.setLoginHosts, loginHostEdit: next)
    }

    func windowWillClose(_ notification: Notification) {
        guard let window = notification.object as? NSWindow else { return }
        if window === gitAppEditor {
            if case .update = ownerCheck?.command.gitAppEdit { cancelOwnerCheck() }
            gitAppEditor = nil
        }
        if window === hostEditor {
            if ownerCheck?.command.op == .setLoginHosts { cancelOwnerCheck() }
            hostEditor = nil
        }
        if window === bindingEditor {
            if ownerCheck?.command.op == .bind { cancelOwnerCheck() }
            bindingEditor = nil
        }
    }

    var canEditGitApps: Bool { status.consoleUnlocked && status.gitApps != nil && !token.isEmpty }

    func editGitApps() {
        guard canEditGitApps, let apps = status.gitApps?.apps else { return }
        NSApp.activate(ignoringOtherApps: true)
        if let gitAppEditor { gitAppEditor.makeKeyAndOrderFront(nil); return }
        let editor = GitAppEditor(draft: GitAppDraft(apps: apps), model: self) { [weak self] in
            self?.gitAppEditor?.close()
        }
        let window = NSWindow(contentViewController: NSHostingController(rootView: editor))
        window.title = "Git 签名应用白名单"
        window.styleMask = [.titled, .closable]
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()
        gitAppEditor = window
        window.makeKeyAndOrderFront(nil)
    }

    func chooseGitApps(_ selected: @escaping @MainActor ([URL]) -> Void) {
        guard let window = gitAppEditor, canEditGitApps else { return }
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = true
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        panel.prompt = "添加"
        panel.beginSheetModal(for: window) { [weak self, weak window] response in
            guard let self, let window, self.gitAppEditor === window, self.canEditGitApps,
                  response == .OK else { return }
            selected(panel.urls)
        }
    }

    func editSSHHosts() {
        guard canEditSSHHosts, let edit = sshStatus?.editor else { return }
        NSApp.activate(ignoringOtherApps: true)
        if let window = hostEditor, window.isVisible { window.makeKeyAndOrderFront(nil); return }
        let editor = SSHHostEditor(text: edit.text, model: self) { [weak self] text in
            guard let self, self.canEditSSHHosts, self.sshStatus?.editor?.session == edit.session,
                  self.sshStatus?.savingHosts != true else { return }
            if let text {
                var next = edit
                next.text = text
                self.send(.setLoginHosts, loginHostEdit: next)
            } else { self.hostEditor?.close() }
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

    var canEditBindings: Bool { state == "ready" && status.consoleUnlocked }

    func closeBindings() { bindingEditor?.close() }

    func editBindings(usingCurrentScan: Bool = false) {
        guard canEditBindings else { return }
        NSApp.activate(ignoringOtherApps: true)
        if let bindingEditor { bindingEditor.makeKeyAndOrderFront(nil); return }
        let editor = BindingEditor(draft: status.bindings, model: self)
        let window = NSWindow(contentViewController: NSHostingController(rootView: editor))
        window.title = "管理密钥绑定 · YubiKey \(serial)"
        window.styleMask = [.titled, .closable]
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()
        bindingEditor = window
        window.makeKeyAndOrderFront(nil)
        if !status.scanning, !usingCurrentScan || status.inventoryID == nil { send(.scanSlots) }
    }

    func refreshLoginStatus() {
        loginStatus = SMAppService.mainApp.status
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
        refreshLoginStatus()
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
        cancelOwnerCheck()
        menuPanel.closeAll()
        bindingEditor?.close()
        gitAppEditor?.close()
        closePanel()
        hostEditor?.close()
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
@MainActor
enum YubiKeyCodeSignApp {
    static func main() {
        let app = NSApplication.shared
        let model = SigningModel()
        app.delegate = model
        app.mainMenu = makeMainMenu()
        // NSApplication holds its delegate weakly.
        withExtendedLifetime(model) { app.run() }
    }

    // Give the active editor standard shortcuts without registering an empty
    // SwiftUI Settings scene that the system can open as a window.
    static func makeMainMenu() -> NSMenu {
        let menu = NSMenu()
        func submenu(_ title: String) -> NSMenu {
            let child = NSMenu(title: title)
            menu.addItem(withTitle: title, action: nil, keyEquivalent: "").submenu = child
            return child
        }
        let app = submenu("YubiKeyCodeSign")
        app.addItem(withTitle: "隐藏", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        app.addItem(withTitle: "退出", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")

        let edit = submenu("编辑")
        edit.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        edit.addItem(withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "z")
            .keyEquivalentModifierMask = [.command, .shift]
        edit.addItem(.separator())
        edit.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "复制", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")

        let window = submenu("窗口")
        window.addItem(withTitle: "关闭", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        window.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        return menu
    }
}
