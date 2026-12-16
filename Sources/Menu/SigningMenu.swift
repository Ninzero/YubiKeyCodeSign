import AppKit
import ServiceManagement
import SigningShared
import SwiftUI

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
        case "pin": "待解锁"
        case "error": "服务离线"
        default: "暂不可用"
        }
    }

    private func slotSummary(_ slot: KeySlot) -> String? {
        if let pending { return pending }
        switch self[slot] {
        case nil, .checking: return "正在检查"
        case .unpaired: return "\(slot.rawValue) 待配对"
        case .keyError(let message): return message
        case .failed: return "暂不可用"
        case .paired: return nil
        }
    }

    func gitSummary(enabled: Bool) -> String {
        if gitError != nil { return "配置异常" }
        if git?.pairedKey != nil && !enabled { return "正在停止接管" }
        guard enabled else { return "未接管" }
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

    func needsAttention(_ slot: KeySlot) -> Bool {
        switch self[slot] {
        case .unpaired, .keyError, .failed: return true
        default: break
        }
        guard slot == .login else { return false }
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

struct SlotOptions: View {
    @ObservedObject var model: SigningModel
    let slot: KeySlot

    var body: some View {
        let status = model.status[slot]
        let name = slot.rawValue
        if model.state != "ready" {
            Text("解锁后可检查 \(name) 密钥")
        } else {
            switch status {
            case nil, .checking:
                Text("正在检查 \(name) 密钥")
            case .unpaired:
                Button(slot == .git ? "配对 9E 签名密钥…" : "配对 9A 登录密钥…") { model.pairKey(slot) }
            case .keyError(let error), .failed(let error):
                Text(error)
            case .paired: EmptyView()
            }
            if let key = status?.publicKey, let fingerprint = status?.fingerprint {
                Button("复制 \(name) 公钥") { copyToClipboard(key) }
                Button("复制 \(name) 公钥指纹") { copyToClipboard(fingerprint) }
            }
            if let status, status != .checking {
                Button("重新检查 \(name)") { model.send(.refreshKey, slot: slot) }
            }
        }
    }
}

struct SigningMenuContent: View {
    @ObservedObject var model: SigningModel
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let deviceError = ["unavailable", "error"].contains(model.state)
        statusLabel(model.status.deviceTitle, model.status.message,
                    symbol: deviceError ? "exclamationmark.triangle" : "key", attention: deviceError)
        deviceAction
        Divider()
        Menu {
            gitOptions
        } label: {
            statusLabel("Git 签名", model.status.gitSummary(enabled: model.managesGit),
                        symbol: "arrow.triangle.branch",
                        attention: model.status.gitError != nil || (model.managesGit && model.status.needsAttention(.git)))
        }
        Menu {
            SSHLoginMenu(model: model)
        } label: {
            statusLabel("SSH 登录", model.status.sshSummary(enabled: model.sshSettings.enabled),
                        symbol: "terminal", attention: model.sshSettings.enabled && model.status.needsAttention(.login))
        }
        Divider()
        Menu {
            if model.loginStatus == .requiresApproval {
                Button("打开登录项设置…") { model.toggleLogin() }
            } else {
                Toggle("登录时启动", isOn: Binding(get: { model.loginStatus == .enabled }, set: { _ in model.toggleLogin() }))
            }
            if let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String, !version.isEmpty {
                Divider()
                Text("YubiKeyCodeSign \(version)")
            }
        } label: {
            Label("通用设置", systemImage: "gearshape")
        }
        Button { NSApp.terminate(nil) } label: { Label("退出", systemImage: "power") }
            .keyboardShortcut("q")
    }

    // Native menu items flatten HStacks. Keep the status in the same attributed
    // title and expand only the space between columns using the menu font.
    private func statusLabel(_ title: String, _ value: String, symbol: String, attention: Bool) -> some View {
        let font = NSFont.menuFont(ofSize: 0)
        let width = ("\(title) \(value)" as NSString).size(withAttributes: [.font: font]).width
        let space = Text(" ").kerning(max(font.pointSize, 15 * font.pointSize - width))
        // AppKit dims the non-interactive device row a second time.
        let warning = colorScheme == .dark ? Color(red: 1, green: 0.74, blue: 0.49) : Color(red: 0.55, green: 0.23, blue: 0)
        let detail = Text(verbatim: value).foregroundColor(attention ? warning : .secondary)
        return Label {
            Text("\(title)\(space)\(detail)")
        } icon: {
            Image(systemName: symbol)
        }
    }

    @ViewBuilder private var deviceAction: some View {
        switch model.state {
        case "candidate":
            Button { model.pair() } label: { Label("配对此钥匙…", systemImage: "link") }
        case "pin":
            Button { model.askForPIN() } label: { Label("输入 PIV PIN 解锁…", systemImage: "lock.open") }
        case "ready":
            Button { model.send(.lock) } label: { Label("锁定本次授权", systemImage: "lock") }
        case "unavailable":
            Button { model.send(.refresh) } label: { Label("重新检查钥匙", systemImage: "arrow.clockwise") }
        case "error":
            Button { model.start() } label: { Label("重新启动签名服务", systemImage: "arrow.clockwise") }
        default: EmptyView()
        }
    }

    @ViewBuilder private var gitOptions: some View {
        Toggle("解锁时接管 Git 签名", isOn: Binding(get: { model.managesGit }, set: { model.setManagesGit($0) }))
        Divider()
        if model.managesGit {
            SlotOptions(model: model, slot: .git)
        } else {
            Text("开启后可配置 Git 签名")
        }
        if let error = model.status.gitError {
            Divider()
            Text(error)
            if model.state != "error" {
                Button("重试 Git 配置") { model.send(model.managesGit ? .enableGit : .disableGit) }
            }
        }
        Divider()
        Button("最近 Git 签名记录…") { model.showSigningHistory() }
    }
}
