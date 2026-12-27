import AppKit
import ServiceManagement
import SigningShared

extension ServiceStatus {
    var deviceTitle: String {
        guard let serial, serial != 0 else { return "YubiKey" }
        return "YubiKey …\(String(serial).suffix(4))"
    }

    private var pending: String? {
        switch state {
        case "ready": nil
        case "starting": "正在连接"
        case "absent": "待插入"
        case "candidate": "待配对"
        case "error": "服务离线"
        default: "暂不可用"
        }
    }

    private func slotSummary(_ purpose: KeyPurpose) -> String? {
        if let pending { return pending }
        if let interaction, interaction.purpose == purpose {
            return interaction.sealingKey == nil ? "等待触摸" : "等待输入 PIN"
        }
        switch self[purpose] {
        case nil, .checking: return "正在检查"
        case .unbound: return "待绑定"
        case .needsPIN: return "待输入 PIN"
        case .paused: return "已暂停"
        case .keyError(let message): return message
        case .failed: return "暂不可用"
        case .paired: return nil
        }
    }

    var offersPIN: Bool {
        let uses = PINOnceUses(bindings: bindings, git: git, ssh: ssh)
        return pinAuthorization == .authorizing || uses.verificationTarget(requested: true) != nil
    }

    var canEnterPIN: Bool {
        guard state == "ready", consoleUnlocked, pinAuthorization != .authorized else { return false }
        if let interaction { return interaction.purpose == nil && interaction.sealingKey != nil }
        return pinAuthorization == .idle && offersPIN
    }

    func gitSummary(enabled: Bool) -> String {
        if gitError != nil { return "配置异常" }
        if git?.pairedKey != nil && !enabled { return "正在停止接管" }
        guard enabled else { return "未接管" }
        if !consoleUnlocked, git?.pairedKey != nil, bindings.git?.pin == .always { return "锁屏已暂停" }
        return slotSummary(.git) ?? "已接管"
    }

    func sshSummary(enabled: Bool) -> String {
        guard enabled else { return "未接管" }
        if let summary = slotSummary(.login) { return summary }
        switch login?.phase {
        case nil: return "正在检查"
        case .confirmHosts: return "待确认白名单"
        case .noHosts: return "待添加主机"
        case .ready(let count): return "就绪 · \(count) 台主机"
        case .paused: return "锁屏已暂停"
        case .failed: return "暂不可用"
        }
    }

    func needsAttention(_ purpose: KeyPurpose) -> Bool {
        switch self[purpose] {
        case .unbound, .needsPIN, .keyError, .failed: return true
        default: break
        }
        guard purpose == .login else { return false }
        switch login?.phase {
        case .confirmHosts, .noHosts, .failed: return true
        default: return false
        }
    }
}

@MainActor
func copyToClipboard(_ text: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
}

@MainActor
final class SigningMenu: NSObject, NSMenuDelegate {
    unowned let model: SigningModel
    let menu = NSMenu()
    private let device = NSMenuItem()
    private let deviceAction = NSMenuItem()
    private let git = NSMenuItem()
    private let ssh = NSMenuItem()
    private lazy var bindings = command("管理密钥绑定…") { $0.editBindings() }
    private let settings = NSMenuItem()

    init(model: SigningModel) {
        self.model = model
        super.init()
        menu.autoenablesItems = false
        menu.delegate = self
        device.isEnabled = false
        settings.title = "通用设置"
        settings.setSymbol("gearshape")
        bindings.setSymbol("key.horizontal")
        for item in [git, ssh, settings] {
            let submenu = NSMenu()
            submenu.autoenablesItems = false
            submenu.delegate = self
            item.submenu = submenu
        }
        let quit = NSMenuItem(title: "退出", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        quit.target = NSApp
        quit.setSymbol("power")
        menu.items = [device, deviceAction, .separator(), git, ssh, .separator(), bindings, settings, quit]
        refresh()
    }

    func refresh() {
        let status = model.status
        let error = ["unavailable", "error"].contains(status.state)
        device.setStatus(status.deviceTitle, status.message,
                         symbol: error ? "exclamationmark.triangle" : "key", attention: error)
        git.setStatus("Git 签名", status.gitSummary(enabled: model.managesGit), symbol: "arrow.triangle.branch",
                      attention: status.gitError != nil || (model.managesGit && status.needsAttention(.git)))
        ssh.setStatus("SSH 登录", status.sshSummary(enabled: model.sshSettings.enabled), symbol: "terminal",
                      attention: model.sshSettings.enabled && status.needsAttention(.login))
        bindings.isEnabled = model.canEditBindings

        // Inserting or removing a row under the pointer moves every native item below it.
        // Defer visibility changes until the next opening, disabling obsolete actions now.
        let tracking = device.view?.window != nil
        if tracking && deviceAction.isHidden { return }
        switch status.state {
        case "candidate": setDeviceAction("配对此钥匙…", "link") { $0.pair() }
        case "ready" where status.pinAuthorization == .authorized:
            setDeviceAction("取消授权", "lock") { $0.send(.revokePIN) }
        case "ready" where status.offersPIN:
            setDeviceAction("输入 PIN", "lock.open", enabled: status.canEnterPIN) { $0.enterPIN() }
        case "unavailable": setDeviceAction("重新检查钥匙", "arrow.clockwise") { $0.send(.refresh) }
        case "error": setDeviceAction("重新启动签名服务", "arrow.clockwise") { $0.start() }
        default:
            if tracking { deviceAction.isEnabled = false }
            else { deviceAction.isHidden = true }
        }
    }

    private func setDeviceAction(_ title: String, _ symbol: String, enabled: Bool = true,
                                 _ action: @escaping (SigningModel) -> Void) {
        deviceAction.isEnabled = enabled
        guard deviceAction.title != title || deviceAction.isHidden else { return }
        deviceAction.isHidden = false
        deviceAction.title = title
        deviceAction.setSymbol(symbol)
        deviceAction.target = self
        deviceAction.action = #selector(invoke)
        deviceAction.representedObject = action
    }

    // Keep the parent items stable during tracking. Populate each submenu from
    // current service state only when AppKit requests its contents.
    func menuNeedsUpdate(_ menu: NSMenu) {
        if menu === self.menu { refresh() }
        if menu === git.submenu { menu.items = gitOptions() }
        if menu === ssh.submenu { menu.items = sshOptions() }
        if menu === settings.submenu { menu.items = generalOptions() }
    }

    func menu(_ menu: NSMenu, willHighlight item: NSMenuItem?) {
        guard menu === self.menu else { return }
        for parent in [git, ssh] {
            (parent.view as? StatusMenuRow)?.setHighlighted(parent === item)
        }
    }

    func menuDidClose(_ menu: NSMenu) {
        // Older systems do not send a final willHighlight(nil) for the root menu.
        self.menu(menu, willHighlight: nil)
    }

    @objc private func invoke(_ sender: NSMenuItem) {
        let action = sender.representedObject as? (SigningModel) -> Void
        action?(model)
    }

    func command(_ title: String, checked: Bool = false, enabled: Bool = true,
                 _ action: @escaping (SigningModel) -> Void) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: #selector(invoke), keyEquivalent: "")
        item.target = self
        item.representedObject = action
        item.state = checked ? .on : .off
        item.isEnabled = enabled
        return item
    }

    func note(_ text: String) -> NSMenuItem {
        let item = NSMenuItem(title: text, action: nil, keyEquivalent: "")
        item.isEnabled = false
        return item
    }

    func pauseCommand(_ purpose: KeyPurpose, enabled: Bool) -> NSMenuItem {
        let status = model.status
        let slot = status[purpose]
        let paused = slot == .paused
        let available = enabled && status.state == "ready" && (paused ? status.consoleUnlocked : slot?.pairedKey != nil)
        let token = status.token
        return command(paused ? "恢复接管" : "暂停接管", enabled: available) { model in
            guard model.status.token == token else { return }
            model.send(paused ? .resume : .pause, purpose: purpose)
        }
    }

    private func generalOptions() -> [NSMenuItem] {
        let needsApproval = model.loginStatus == .requiresApproval
        var items = [command(needsApproval ? "打开登录项设置…" : "登录时启动",
                             checked: model.loginStatus == .enabled) { $0.toggleLogin() }]
        if let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String, !version.isEmpty {
            items += [.separator(), note("YubiKeyCodeSign \(version)")]
        }
        return items
    }

    func slotOptions(_ purpose: KeyPurpose) -> [NSMenuItem] {
        guard model.canEditBindings else { return [note("连接已配对的钥匙后可管理密钥")] }
        let binding = model.status.bindings[purpose]
        let role = purpose == .git ? "签名密钥" : "登录密钥"
        let label = binding.map { "\(role) · \($0.slot.name) · \($0.algorithm.title)…" } ?? "选择\(role)…"
        var items = [command(label) { $0.editBindings() }]
        guard let binding else { return items }
        items.append(note(binding.policy))
        items.append(note(binding.interaction))
        let status = model.status[purpose]
        switch status {
        case .keyError(let error), .failed(let error): items.append(note(error))
        case .checking: items.append(note("正在检查密钥"))
        default: break
        }
        items.append(command("复制已绑定公钥") { _ in copyToClipboard(binding.publicKey) })
        items.append(command("复制公钥指纹") { _ in copyToClipboard(binding.fingerprint) })
        if status != nil, status != .paused {
            items.append(command("重新检查 \(binding.slot.name)") { $0.send(.refreshKey, purpose: purpose) })
        }
        return items
    }

    private func gitOptions() -> [NSMenuItem] {
        var items = [command("接管 Git 签名", checked: model.managesGit) { $0.setManagesGit(!$0.managesGit) },
                     pauseCommand(.git, enabled: model.managesGit),
                     NSMenuItem.separator()]
        items += slotOptions(.git)
        if let error = model.status.gitError {
            items += [.separator(), note(error)]
            if model.state != "error" {
                items.append(command("重试 Git 配置") { $0.send($0.managesGit ? .enableGit : .disableGit) })
            }
        }
        items += [.separator(), command("最近 Git 签名记录…") { $0.showSigningHistory() }]
        return items
    }
}
