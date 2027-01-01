import AppKit
import SigningShared

extension GitAppStatus {
    var forwardsAll: Bool { enabled && apps.isEmpty }

    var scopeSummary: String {
        guard enabled else { return "全部应用" }
        return apps.isEmpty ? "全部转交" : "仅 \(apps.count) 个"
    }

    var scopeDescription: String {
        if !enabled {
            return apps.isEmpty ? "当前允许所有应用，可以先添加应用再开启限制。" : "当前允许所有应用。已保存的名单暂不生效。"
        }
        return apps.isEmpty ? "名单为空，所有请求都会转交原 SSH 签名程序。" : "其他应用和来源不明的请求沿用原 SSH 签名程序。"
    }
}

extension ServiceStatus {
    var keySymbolName: String {
        state == "ready" && pinAuthorization == .authorized ? "key.fill" : "key"
    }

    var deviceTitle: String { deviceType ?? "YubiKey" }

    var deviceSerialLine: String? {
        guard let serial, serial != 0 else { return nil }
        return "Serial Number: \(serial)"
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

    func gitSummary(enabled: Bool, allowLocked: Bool = true) -> String {
        if gitError != nil { return "配置异常" }
        if git?.pairedKey != nil && !enabled { return "正在停止接管" }
        guard enabled else { return "未接管" }
        if !consoleUnlocked, git?.pairedKey != nil, !allowLocked || bindings.git?.pin == .always { return "锁屏已暂停" }
        if git?.pairedKey != nil, let gitApps, gitApps.forwardsAll {
            return gitApps.error == nil ? "待添加应用" : "白名单异常"
        }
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
        case .readyAll: return "就绪 · 全部主机"
        case .paused: return "锁屏已暂停"
        case .failed: return "暂不可用"
        }
    }

    func needsAttention(_ purpose: KeyPurpose) -> Bool {
        switch self[purpose] {
        case .unbound, .needsPIN, .keyError, .failed: return true
        default: break
        }
        if purpose == .git {
            return git?.pairedKey != nil && gitApps?.forwardsAll == true
        }
        switch login?.phase {
        case .confirmHosts, .noHosts, .failed: return true
        default: return false
        }
    }

    func pauseOperation(for purpose: KeyPurpose, enabled: Bool) -> Control.Operation? {
        guard enabled, state == "ready" else { return nil }
        if self[purpose] == .paused { return consoleUnlocked ? .resume : nil }
        return self[purpose]?.pairedKey == nil ? nil : .pause
    }
}

@MainActor
@discardableResult
func copyToClipboard(_ text: String) -> Bool {
    NSPasteboard.general.clearContents()
    return NSPasteboard.general.setString(text, forType: .string)
}

/// The grant belongs to the connection, independently of either feature's switch.
enum DeviceAction: String {
    case pair = "配对此钥匙…"
    case enterPIN = "输入 PIN"
    case revoke = "取消授权"
    case retry = "重新检查钥匙"
    case restart = "重新启动签名服务"

    var icon: String {
        switch self {
        case .pair: "link"
        case .enterPIN: "lock.open"
        case .revoke: "lock"
        case .retry, .restart: "arrow.clockwise"
        }
    }
}

extension ServiceStatus {
    var deviceAction: DeviceAction? {
        switch state {
        case "candidate": .pair
        case "ready" where pinAuthorization == .authorized: .revoke
        case "ready" where offersPIN: .enterPIN
        case "unavailable": .retry
        case "error": .restart
        default: nil
        }
    }

    var canPerformDeviceAction: Bool {
        guard consoleUnlocked, let deviceAction else { return false }
        switch deviceAction {
        case .enterPIN: return canEnterPIN
        case .pair: return certificate != nil
        default: return true
        }
    }
}

extension SigningModel {
    func performDeviceAction(_ action: DeviceAction, token: String) {
        guard status.token == token, status.deviceAction == action, status.canPerformDeviceAction else { return }
        switch action {
        case .pair: pair()
        case .enterPIN: enterPIN()
        case .revoke: send(.revokePIN)
        case .retry: send(.refresh)
        case .restart: start()
        }
    }
}
