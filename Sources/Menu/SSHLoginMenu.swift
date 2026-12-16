import AppKit
import SigningShared
import SwiftUI

struct SSHLoginMenu: View {
    @ObservedObject var model: SigningModel

    private func setting(_ path: WritableKeyPath<LoginSettings, Bool>) -> Binding<Bool> {
        Binding(get: { model.sshSettings[keyPath: path] }, set: { enabled in
            var settings = model.sshSettings
            settings[keyPath: path] = enabled
            model.setSSH(settings)
        })
    }

    var body: some View {
        Toggle("解锁时接管 SSH 登录", isOn: setting(\.enabled))
        Divider()
        if model.sshSettings.enabled {
            if let status = model.sshStatus {
                guidance(status.phase)
                Button("本次 SSH 签名记录…") { history() }
                if status.phase != .noHosts {
                    Button("服务器白名单…") { model.editSSHHosts() }
                        .disabled(!model.canEditSSHHosts)
                }
            }
            Toggle("锁屏时允许 SSH 登录", isOn: setting(\.allowLocked))
            Divider()
            SlotOptions(model: model, slot: .login)
            Button("复制 SSH 配置") { copyToClipboard(LoginHostList.include) }
        } else {
            Text("开启后可配置 SSH 登录")
        }
    }

    @ViewBuilder private func guidance(_ phase: LoginStatus.Phase) -> some View {
        switch phase {
        case .noHosts:
            Button("添加白名单主机…") { model.editSSHHosts() }.disabled(!model.canEditSSHHosts)
            Divider()
        case .confirmHosts:
            Text("请核对旧版服务器白名单并保存")
            Divider()
        case .paused:
            Text("锁屏期间暂停 SSH 登录")
            Divider()
        case .failed(let error):
            Text(error)
            Divider()
        case .ready: EmptyView()
        }
    }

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

    private func history() {
        let alert = NSAlert()
        alert.messageText = "本次 SSH 签名记录"
        alert.informativeText = "最多显示 20 条 9A 签名请求，含远程用户名和 SSH 主机名。签名成功后，服务器仍需完成认证。"
        let events = model.sshStatus?.recent ?? []
        _ = textArea(alert, content: events.isEmpty ? "暂无记录" : events.joined(separator: "\n\n"))
        alert.addButton(withTitle: "关闭")
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }
}

struct SSHHostEditor: View {
    @State var text: String
    @ObservedObject var model: SigningModel
    let finish: (String?) -> Void

    var body: some View {
        let parsed = Result { try LoginHostList(text) }
        let saving = model.sshStatus?.savingHosts == true
        VStack(alignment: .leading, spacing: 12) {
            Text("每行填写一个连接时使用的域名或 SSH 别名，例如 github.com。")
            if model.sshStatus?.phase == .confirmHosts {
                Text("已从旧名单提取主机名。确认保存后，服务器身份由 OpenSSH 校验，应用将停止比对旧指纹。")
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
        .disabled(saving || !model.canEditSSHHosts)
    }
}
