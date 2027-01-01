import AppKit
import SigningShared
import SwiftUI

extension ServiceStatus {
    var sshOverviewNotice: String? {
        if ssh?.pairedKey != nil, login?.phase == .noHosts {
            return "请在“管理指定主机”中添加主机或关闭限制。首次使用时，请在“\(MenuPage.sshKey.title)”中复制 SSH 配置行。"
        }
        return sshNotice
    }

    var sshNotice: String? {
        switch ssh {
        case .keyError(let error), .failed(let error): return error
        case .needsPIN: return "请在首页选择“输入 PIN”，授权本次连接。"
        case .unbound: return "请在“\(MenuPage.sshKey.title)”中选择一把密钥。"
        default: break
        }
        switch login?.phase {
        case .noHosts: return "请添加主机或关闭“仅允许指定主机”。"
        case .confirmHosts: return "请核对服务器白名单并重新保存。"
        case .paused: return "锁屏期间暂停 SSH 登录。"
        case .failed(let error): return error
        case .ready where login?.needsConfigUpdate == true:
            return "重新保存白名单后，首次连接可确认服务器指纹。"
        default: return nil
        }
    }
}

extension LoginStatus {
    var scopeSummary: String? {
        switch phase {
        case .ready(let count): "\(count) 台"
        case .readyAll: "全部主机"
        case .noHosts: "未添加主机"
        default: nil
        }
    }
}

extension LoginHostEdit {
    var scopeDescription: String {
        if scope == .all {
            return text.isEmpty ? "当前接管全部主机，无需添加主机。" : "当前接管全部主机。已保存的名单暂不生效。"
        }
        return text.isEmpty ? "名单为空，所有主机沿用原 SSH 配置。" : "按域名或别名精确匹配，其他主机沿用原 SSH 配置。"
    }
}

extension PanelPageView {
    private func setting(_ keyPath: WritableKeyPath<LoginSettings, Bool>) -> Binding<Bool> {
        let token = status.token
        return Binding {
            model.sshSettings[keyPath: keyPath]
        } set: { value in
            guard model.status.token == token, model.status.consoleUnlocked else { return }
            var next = model.sshSettings
            next[keyPath: keyPath] = value
            model.setSSH(next)
        }
    }

    private var settings: LoginSettings { model.sshSettings }
    private var binding: KeyBinding? { model.canEditBindings ? status.bindings.login : nil }

    var sshOverview: some View {
        VStack(alignment: .leading, spacing: 10) {
            section {
                Toggle(isOn: setting(\.enabled)) {
                    rowLabel("用 YubiKey 处理 SSH 登录", icon: "key")
                }
                .padding(.horizontal, 12).frame(height: 38)
                Divider()
                Toggle(isOn: setting(\.allowLocked)) {
                    rowLabel("锁屏时仍允许登录", icon: "lock")
                }
                .padding(.horizontal, 12).frame(height: 38)
                .disabled(!settings.enabled)
            }
            .toggleStyle(.switch)
            .controlSize(.small)
            if settings.enabled && settings.allowLocked && binding?.pin == .always {
                hint("这把密钥每次都要输入 PIN，锁屏时仍会暂停登录。")
            }
            if settings.enabled, let notice = status.sshOverviewNotice { hint(notice) }
            section {
                pauseButton(.login, enabled: settings.enabled)
                Divider()
                row("管理指定主机", icon: "desktopcomputer", detail: status.login?.scopeSummary) { navigation?.push(.hosts) }
                    .disabled(!model.canEditSSHHosts)
                Divider()
                row("查看签名记录", icon: "clock") { navigation?.push(.sshHistory) }
            }
            section { keyRow(.login) }
        }
    }

    var sshSetup: some View {
        VStack(alignment: .leading, spacing: 10) {
            keyDetails(.login, enabled: settings.enabled)
            if settings.enabled, status.ssh != .unbound, let notice = status.sshNotice { hint(notice) }
            Text("首次设置").font(.subheadline).foregroundStyle(.secondary).padding(.leading, 3)
            section {
                PanelCopyButton(title: "复制登录公钥", value: binding?.publicKey, step: 1, detail: "添加到服务器或托管平台的账号")
                Divider()
                Button { navigation?.push(.hosts) } label: {
                    SetupRow(number: 2, title: "管理指定主机",
                             detail: settings.enabled ? "添加主机或选择接管全部主机" : "请先开启“用 YubiKey 处理 SSH 登录”",
                             symbol: "chevron.right")
                }
                .buttonStyle(PanelRowStyle())
                .disabled(!model.canEditSSHHosts)
                Divider()
                PanelCopyButton(title: "复制 SSH 配置行", value: LoginHostList.include, step: 3, detail: "粘贴到 ~/.ssh/config 开头")
            }
        }
    }

    var hosts: some View {
        VStack(alignment: .leading, spacing: surface == .sectionWindow ? 10 : 12) {
            if model.canEditSSHHosts, let edit = model.sshStatus?.editor {
                let names = edit.text.split(separator: "\n").map(String.init)
                section {
                    Toggle(isOn: Binding(get: { model.sshStatus?.editor?.scope == .listed }, set: { limited in
                        model.setSSHScope(limited ? .listed : .all, for: edit)
                    })) {
                        rowLabel("仅允许指定主机", icon: "checkmark.shield")
                        if model.sshStatus?.savingHosts == true { ProgressView().controlSize(.small) }
                    }
                    .padding(.horizontal, 12).frame(height: 38)
                    .toggleStyle(.switch).controlSize(.small)
                    .help("切换接管范围需要登录密钥签名。请先完成白名单编辑。")
                    .disabled(!model.canChangeSSHScope)
                }
                allowlist(names, id: \.self, noun: "主机", emptyIcon: "desktopcomputer",
                          caption: edit.scopeDescription) { name in
                    Image(systemName: "server.rack").frame(width: 20).foregroundStyle(.secondary)
                    Text(verbatim: name).font(.system(.body, design: .monospaced))
                        .textSelection(.enabled).help(name)
                } edit: {
                    guard model.sshStatus?.editor?.session == edit.session else { return }
                    dismissPopover()
                    model.editSSHHosts()
                }
            } else {
                hint("登录密钥就绪后可管理主机。")
            }
        }
        .disabled(model.authenticating || model.sshStatus?.savingHosts == true || status.savingBindings)
    }
}

struct SSHHostEditor: View {
    // Use the property wrapper even on SDKs whose command-line tools omit the State macro plugin.
    typealias TextState = State<String>
    @TextState var text: String
    @ObservedObject var model: SigningModel
    let finish: (String?) -> Void

    var body: some View {
        let parsed = Result { try LoginHostList(text) }
        let saving = model.sshStatus?.savingHosts == true
        VStack(alignment: .leading, spacing: 12) {
            Text("每行填写一个连接时使用的域名或 SSH 别名，例如 github.com。")
            if model.sshStatus?.phase == .confirmHosts {
                Text("已从旧名单提取主机名。请核对后重新签署，服务器身份由 OpenSSH 校验。")
                    .foregroundStyle(.secondary)
            }
            if let binding = model.status.bindings.login {
                Text("保存时由 \(binding.slot.name) 登录密钥签名。\(binding.pin == .never ? "需验证 Mac 身份。" : "")\(binding.interaction)")
                    .foregroundStyle(.secondary)
            }
            TextEditor(text: $text)
                .font(.system(size: 12, design: .monospaced))
                .disableAutocorrection(true)
                .frame(height: 180)
                .border(Color.secondary.opacity(0.4))
                .accessibilityLabel("SSH 主机名或别名")
            if case .failure(let error) = parsed {
                Text(error.localizedDescription).foregroundStyle(.red)
            } else if let error = model.sshStatus?.hostSaveError {
                Text(error).foregroundStyle(.red)
            } else if model.sshStatus?.editor?.scope == .all {
                Text("最多 \(LoginHostList.limit) 个主机。当前接管全部主机，重新开启限制后名单才会生效。")
                    .foregroundStyle(.secondary)
            } else {
                Text("最多 \(LoginHostList.limit) 个主机，精确匹配。未列出的主机沿用原 SSH 配置。")
                    .foregroundStyle(.secondary)
            }
            Text("首次使用时，请在“SSH 登录 → \(MenuPage.sshKey.title)”中点按“复制 SSH 配置行”，粘贴到 ~/.ssh/config 开头。")
                .font(.callout)
            HStack {
                if saving {
                    ProgressView().controlSize(.small)
                    Text("正在保存…")
                }
                Spacer()
                Button("取消") { finish(nil) }.keyboardShortcut(.cancelAction)
                Button("保存") {
                    if case .success(let hosts) = parsed { finish(hosts.text) }
                }
                .disabled((try? parsed.get()) == nil)
                .keyboardShortcut("s", modifiers: .command)
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 585)
        .disabled(saving || model.authenticating || !model.canEditSSHHosts)
    }
}
