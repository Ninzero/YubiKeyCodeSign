import AppKit
import SigningShared
import SwiftUI

extension SigningMenu {
    func sshOptions() -> [NSMenuItem] {
        let settings = model.sshSettings
        var items = [command("接管 SSH 登录", checked: settings.enabled) { model in
            var next = model.sshSettings
            next.enabled.toggle()
            model.setSSH(next)
        }, pauseCommand(.login, enabled: settings.enabled), NSMenuItem.separator()]
        items += slotOptions(.login)
        items.append(command("复制 SSH 配置") { _ in copyToClipboard(LoginHostList.include) })
        guard settings.enabled else { return items }
        items.append(.separator())
        if let status = model.sshStatus {
            switch status.phase {
            case .noHosts:
                items += [command("添加白名单主机…", enabled: model.canEditSSHHosts) { $0.editSSHHosts() }, .separator()]
            case .confirmHosts:
                items += [note("请核对服务器白名单并保存"), .separator()]
            case .paused:
                items += [note("锁屏期间暂停 SSH 登录"), .separator()]
            case .failed(let error):
                items += [note(error), .separator()]
            case .ready:
                if status.needsConfigUpdate {
                    items += [note("重新保存白名单后，首次连接可确认服务器指纹"), .separator()]
                }
            }
            items.append(command("本次 SSH 签名记录…") { $0.showSSHHistory() })
            if status.phase != .noHosts {
                items.append(command("服务器白名单…", enabled: model.canEditSSHHosts) { $0.editSSHHosts() })
            }
        }
        items.append(command("锁屏时允许 SSH 登录", checked: settings.allowLocked) { model in
            var next = model.sshSettings
            next.allowLocked.toggle()
            model.setSSH(next)
        })
        if settings.allowLocked, model.status.bindings.login?.pin == .always {
            items.append(note("PIN Always 要求每次输入 PIN，锁屏时暂停登录"))
        }
        return items
    }
}

extension SigningModel {
    private func textArea(_ alert: NSAlert, content: String) -> NSTextView {
        let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 440, height: 185))
        scroll.hasVerticalScroller = true
        let text = NSTextView(frame: scroll.contentView.bounds)
        text.isEditable = false
        text.isRichText = false
        text.isVerticallyResizable = true
        text.textContainer?.widthTracksTextView = true
        text.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        text.string = content
        scroll.documentView = text
        alert.accessoryView = scroll
        alert.window.initialFirstResponder = text
        return text
    }

    fileprivate func showSSHHistory() {
        let alert = NSAlert()
        alert.messageText = "本次 SSH 签名记录"
        alert.informativeText = "最多显示 20 条 SSH 签名请求，含远程用户名和 SSH 主机名。签名成功后，服务器仍需完成认证。"
        let events = sshStatus?.recent ?? []
        _ = textArea(alert, content: events.isEmpty ? "暂无记录" : events.joined(separator: "\n\n"))
        alert.addButton(withTitle: "关闭")
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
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
            } else {
                Text("最多 \(LoginHostList.limit) 个主机，精确匹配。未列出的主机沿用原 SSH 配置。")
                    .foregroundStyle(.secondary)
            }
            Text("首次使用时，请点按“复制 SSH 配置”，将复制的内容粘贴到 ~/.ssh/config 开头。")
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
