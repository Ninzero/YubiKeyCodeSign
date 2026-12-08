import SigningShared
import AppKit
import ServiceManagement
import SwiftUI

private func shellQuote(_ value: String) -> String {
    "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

@MainActor
final class SigningModel: ObservableObject {
    @Published var state = "starting"
    @Published var message = "正在连接签名服务"
    @Published var serial = 0
    @Published var fingerprint = ""
    @Published var paired = false
    @Published var loginStatus = SMAppService.mainApp.status
    private var sealingKey: SecKey?
    private var token = ""
    private var process: Process?
    private var control: FileHandle?
    private var pinPanel: PINPanel?
    private var errorOutput = ""
    private let writer = DispatchQueue(label: "YubiKeyCodeSign.control")

    init() {
        signal(SIGPIPE, SIG_IGN)
        start()
    }

    func start() {
        guard process == nil else { return }
        guard let executable = Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("yksign-agent"),
              FileManager.default.isExecutableFile(atPath: executable.path) else {
            state = "error"
            message = "应用内的签名服务不完整，请从安装映像重新复制应用。"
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
            state = "error"
            message = "启动签名服务失败：\(error.localizedDescription)"
            return
        }
        process = task
        control = input.fileHandleForWriting
        errorOutput = ""
        Task { [weak self] in
            do {
                for try await line in out.fileHandleForReading.bytes.lines {
                    guard let self, self.process === task else { return }
                    self.update(line)
                }
            } catch { /* The service can close its output on exit. */ }
            guard let self, self.process === task else { return }
            self.closePanel()
            self.process = nil
            self.control = nil
            self.state = "error"
            self.message = self.errorOutput.isEmpty ? "签名服务已退出，可重新启动" : self.errorOutput
        }
    }

    private func update(_ line: String) {
        guard let event = try? JSONDecoder().decode(ServiceStatus.self, from: Data(line.utf8)) else { return }
        if token != event.token || event.state != "pin" { closePanel() }
        state = event.state
        token = event.token
        paired = event.paired
        serial = Int(event.serial ?? 0)
        fingerprint = event.fingerprint ?? ""
        message = event.message
        sealingKey = event.sealingKey.flatMap { try? PINEnvelope.publicKey($0) }
        if state == "error" { errorOutput = message }
        if state == "pin" && event.prompt { askForPIN() }
    }

    func send(_ operation: Control.Operation, sealedPIN: Data? = nil) {
        guard let control,
              var message = try? JSONEncoder().encode(Control(operation, token: token, sealedPIN: sealedPIN)) else { return }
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
        guard state == "candidate" else { return }
        let expected = token
        let alert = NSAlert()
        alert.messageText = paired ? "替换已配对的签名密钥？" : "配对此 YubiKey？"
        alert.informativeText = "序列号 \(serial)\n9E 公钥指纹\n\(fingerprint)"
        alert.addButton(withTitle: "配对")
        alert.addButton(withTitle: "取消")
        NSApp.activate(ignoringOtherApps: true)
        if alert.runModal() == .alertFirstButtonReturn && expected == token { send(.pair) }
    }

    func copyGitCommand() {
        let path = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/git-ssh-sign").path
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString("git config --global gpg.ssh.program " + shellQuote(path), forType: .string)
    }

    func showSigningHistory() {
        let events = SigningHistory.recent(in: SigningHistory.runtime).reversed()
        let alert = NSAlert()
        alert.messageText = "最近签名记录"
        if events.isEmpty {
            alert.informativeText = "暂无可读取的签名记录。使用此版本的 Helper 提交后可在这里查看。"
        } else {
            alert.informativeText = "最近 \(events.count) 条，最新在上。转交记录表示 Helper 已选择 1Password，批准结果由 1Password 显示。"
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

    func quit() {
        closePanel()
        try? control?.close()
        if let task = process, task.isRunning { task.terminate() }
        NSApp.terminate(nil)
    }
}

@main
struct YubiKeyCodeSignApp: App {
    @StateObject private var model = SigningModel()

    var body: some Scene {
        MenuBarExtra {
            Text(model.message)
            if model.serial != 0 { Text("YubiKey \(String(model.serial)) · PIV 9E") }
            if !model.fingerprint.isEmpty {
                Button("复制 9E 公钥指纹") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(model.fingerprint, forType: .string)
                }
            }
            if model.state == "candidate" { Button("配对此钥匙…") { model.pair() } }
            if model.state == "pin" { Button("输入 PIV PIN…") { model.askForPIN() } }
            if model.state == "ready" { Button("锁定签名") { model.send(.lock) } }
            if model.state == "unavailable" { Button("重新检查钥匙") { model.send(.refresh) } }
            if model.state == "error" { Button("重新启动签名服务") { model.start() } }
            Divider()
            Button("最近签名记录…") { model.showSigningHistory() }
            Button("复制 Git 配置命令") { model.copyGitCommand() }
            Button(model.loginStatus == .enabled ? "关闭登录时启动" :
                    model.loginStatus == .requiresApproval ? "打开登录项设置…" : "登录时启动") { model.toggleLogin() }
            Divider()
            Button("退出") { model.quit() }.keyboardShortcut("q")
        } label: {
            Image(systemName: model.state == "ready" ? "key.fill" : "key")
                .accessibilityLabel("YubiKeyCodeSign")
        }
    }
}
