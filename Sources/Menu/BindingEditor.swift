import AppKit
import SigningShared
import SwiftUI

extension ServiceStatus {
    func otherSlots(for key: KeyBinding) -> [PIVSlot] {
        let fingerprint = key.fingerprint
        return slots.filter { $0.slot != key.slot && $0.fingerprint == fingerprint }.map(\.slot)
    }

    /// Revalidate both before and after a macOS authorization. A rescan can
    /// change the key at a selected slot while leaving the device connected.
    func canApply(_ command: Control) -> Bool {
        guard consoleUnlocked, token == command.token, !token.isEmpty else { return false }
        switch command.op {
        case .pair: return state == "candidate" && certificate != nil
        case .setGitApps:
            guard let gitApps, !savingBindings, let edit = command.gitAppEdit else { return false }
            switch edit {
            case .enable(let enabled): return gitApps.enabled != enabled
            case .update(let removing, let adding):
                let current = Set(gitApps.apps.map(\.id))
                return (!removing.isEmpty || !adding.isEmpty) && removing.isSubset(of: current)
                    && current.subtracting(removing).isDisjoint(with: adding.keys)
                    && adding.values.allSatisfy { $0.hasPrefix("/") && $0.utf8.count <= 4096 }
            }
        case .setLoginHosts:
            guard let edit = command.loginHostEdit, let key = bindings.login else { return false }
            return state == "ready" && login?.editor?.session == edit.session && ssh?.pairedKey == key.key
                && login?.savingHosts != true && !savingBindings
        case .bind:
            guard state == "ready", !scanning, !savingBindings, let inventoryID, command.requestID == inventoryID,
                  let draft = command.bindings, draft != bindings else { return false }
            return KeyPurpose.allCases.allSatisfy { purpose in
                guard let selected = draft[purpose], selected != bindings[purpose] else { return true }
                return slots.contains { $0.slot == selected.slot && $0.binding == selected }
            }
        default: return false
        }
    }

    func ownerAuthenticationReason(for command: Control) -> String? {
        switch command.op {
        case .pair where bindings.git?.pin == .never || bindings.login?.pin == .never:
            return "允许替换绑定了免 PIN 密钥的 YubiKey"
        case .setLoginHosts where bindings.login?.pin == .never:
            if command.loginHostEdit?.scope == .all, login?.editor?.scope != .all {
                return "允许免 PIN 登录密钥用于全部 SSH 主机"
            }
            return "允许为免 PIN 登录密钥更新 SSH 服务器白名单"
        case .setGitApps where bindings.git?.pin == .never:
            switch command.gitAppEdit {
            case .update(_, let adding) where adding.isEmpty: return nil
            case .update, .enable(false): return "允许更多应用使用免 PIN 的 Git 签名密钥"
            default: return nil
            }
        case .bind:
            guard let next = command.bindings else { return nil }
            for purpose in KeyPurpose.allCases where bindings[purpose] != next[purpose] {
                if bindings[purpose]?.pin == .never || next[purpose]?.pin == .never {
                    return "允许更改免 PIN 密钥的用途"
                }
            }
            return nil
        default: return nil
        }
    }
}

/// Keep the selected key and policies in the draft. Selecting by slot number
/// alone could silently select a replacement key when the list is refreshed.
struct BindingEditor: View {
    typealias DraftState = State<KeyBindings>
    typealias ToggleState = State<Bool>
    @DraftState var draft: KeyBindings
    @ToggleState private var showEmpty = false
    @ObservedObject var model: SigningModel
    private var status: ServiceStatus { model.status }

    var body: some View {
        let command = Control(.bind, token: status.token, bindings: draft, requestID: status.inventoryID)
        let canApply = status.canApply(command)
        let needsFingerprintCheck = KeyPurpose.allCases.contains { purpose in
            guard let selected = draft[purpose] else { return false }
            return selected.key != status.bindings[purpose]?.key
        }
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                if status.scanning {
                    ProgressView().controlSize(.small)
                    Text("正在检查 PIV 槽位…")
                } else {
                    Text("\(status.slots.filter { $0.binding != nil }.count) 个可用槽位")
                    Button { model.send(.scanSlots) } label: { Label("重新扫描", systemImage: "arrow.clockwise") }
                }
                Spacer()
                Toggle("显示空槽位", isOn: $showEmpty)
            }
            Divider()
            selection(.git)
            Divider()
            selection(.login)
            Divider()
            if let git = draft.git, git.key == draft.login?.key {
                warning("两个功能将使用同一把密钥。更换或撤销此密钥可能同时影响两项用途。")
            }
            if Set([draft.git?.pin, draft.login?.pin]) == [.once, .always] {
                Text("同一设备共用 PIV PIN。仅 Once 用途可使用本次授权的加密缓存，Always 仍需每次输入。")
                    .foregroundStyle(.secondary)
            }
            if [draft.git, draft.login].contains(where: { $0?.pin == .never && $0?.touch == .never }) {
                warning("免 PIN 且免触摸的密钥无需本人确认即可签名。请妥善保管钥匙。")
            }
            if let message = status.bindingError { Text(message).foregroundStyle(.red) }
            HStack {
                if canApply && needsFingerprintCheck {
                    Text("请核对公钥指纹。").foregroundStyle(.secondary)
                }
                if status.savingBindings {
                    ProgressView().controlSize(.small)
                    Text("正在复核密钥…")
                } else if status.ownerAuthenticationReason(for: command) != nil {
                    Label("更改需验证 Mac 身份", systemImage: "lock")
                }
                Spacer()
                Button("取消") { model.closeBindings() }.keyboardShortcut(.cancelAction)
                Button("确认绑定") {
                    model.send(.bind, bindings: draft, requestID: command.requestID)
                }
                .buttonStyle(.borderedProminent)
                .disabled(!canApply)
            }
        }
        .padding(20)
        .frame(width: 585)
        .fixedSize(horizontal: false, vertical: true)
        .disabled(status.savingBindings || model.authenticating)
    }

    private func warning(_ text: String) -> some View {
        Label(text, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
    }

    private func unbindLabel(for slots: [SlotInfo]) -> Text {
        let action = "解除绑定"
        let hint = "不会移除卡上密钥"
        // Native menus flatten the label into one attributed title, ignoring HStack spacers.
        let font = NSFont.menuFont(ofSize: 0)
        func width(_ text: String) -> CGFloat { text.size(withAttributes: [.font: font]).width }
        let menuWidth = slots.map { width($0.menuTitle) }.max() ?? 0
        let gap = Text(" ").kerning(max(16, menuWidth - width("\(action) \(hint)")))
        return Text("\(action)\(gap)\(Text(hint).foregroundColor(.secondary))")
    }

    private func selection(_ purpose: KeyPurpose) -> some View {
        let saved = status.bindings[purpose]
        let selected = draft[purpose]
        let slots = status.slots.filter { showEmpty || !$0.empty }
        let match = status.slots.first { $0.binding == selected && selected != nil }
        return VStack(alignment: .leading, spacing: 7) {
            HStack {
                Label(purpose.title, systemImage: purpose == .git ? "arrow.triangle.branch" : "terminal")
                    .font(.headline)
                Spacer()
                Menu {
                    Button { draft[purpose] = nil } label: {
                        if saved != nil { unbindLabel(for: slots) }
                        else { Text("暂不绑定") }
                    }
                    if let saved, !status.slots.contains(where: { $0.binding == saved }) {
                        Button("保留原 \(saved.slot.name) 绑定") { draft[purpose] = saved }
                    }
                    Divider()
                    ForEach(slots, id: \.slot) { slot in
                        Toggle(slot.menuTitle, isOn: Binding(
                            get: { slot.binding != nil && slot.binding == selected },
                            set: { if $0, let key = slot.binding { draft[purpose] = key } }
                        ))
                        .disabled(slot.binding == nil)
                    }
                } label: {
                    Text(selected.map { "\($0.slot.name) · \($0.algorithm.title)" } ?? "未绑定")
                }
                .frame(width: 255)
                .accessibilityLabel("\(purpose.title)密钥")
                .disabled(status.scanning || status.inventoryID == nil)
            }
            if let key = selected {
                let copies = status.otherSlots(for: key)
                Text(key.fingerprint).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                Text(key.policy).foregroundStyle(.secondary).help(key.policySummary)
                if !copies.isEmpty && !status.scanning {
                    warning("槽位 \(copies.map(\.name).joined(separator: "、")) 也有这一公钥。其他副本可能使用更宽松的策略。")
                }
                if !status.scanning, status.inventoryID != nil, match == nil {
                    warning(key == saved ? "未找到原密钥或策略已变。可保留原绑定，或重新选择并核对密钥。"
                                         : "选中的密钥已变化，请重新选择。")
                } else if saved?.key != key.key {
                    Text(purpose == .git
                         ? "本机进程可请求 Git 签名，请同步 Git 的签名公钥和验签配置。"
                         : "请在服务器登记登录公钥，并在 SSH 登录菜单中确认接管范围和白名单。")
                        .font(.callout)
                }
            } else {
                Text(saved == nil ? "可以稍后再选择密钥。" : "仅解除绑定，不会删除卡上的密钥。")
                    .foregroundStyle(.secondary)
            }
        }
    }
}

extension SlotInfo {
    var menuTitle: String {
        let origin = generated.map { $0 ? "卡内生成" : "外部导入" }
        let shortID = fingerprint.map { String($0.dropFirst(7).prefix(8)) + "…" }
        return [slot.name, algorithm, origin, shortID, policy, empty ? "空槽位" : problem]
            .compactMap { $0 }.joined(separator: " · ")
    }
}
