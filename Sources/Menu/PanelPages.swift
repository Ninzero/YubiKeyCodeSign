import AppKit
import ServiceManagement
import SigningShared
import SwiftUI

struct PanelPageView: View {
    @ObservedObject var model: SigningModel
    let page: MenuPage
    let detached: Bool
    let width: CGFloat
    weak var navigation: MenuPageController?
    var status: ServiceStatus { model.status }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if page == .home { deviceHeader }
            else { header }
            switch page {
            case .home: home
            case .git: gitOverview
            case .gitKey: gitKey
            case .ssh: sshOverview
            case .sshKey: sshSetup
            case .hosts: hosts
            case .gitHistory: GitHistoryView()
            case .sshHistory:
                HistoryView(events: model.sshSettings.enabled ? model.sshStatus?.recent ?? [] : [],
                            note: "仅保留本次最近 20 条请求。签名成功后，服务器仍需完成认证。")
            case .settings: settingsPage
            }
        }
        .padding(detached ? 18 : 14)
        .frame(width: width)
        .fixedSize(horizontal: false, vertical: true)
        .onGeometryChange(for: CGFloat.self, of: { $0.size.height }) { height in
            // Resizing an AppKit window during a SwiftUI layout pass is reentrant.
            DispatchQueue.main.async { [weak navigation] in navigation?.updateHeight(height, for: page) }
        }
    }

    private var header: some View {
        HStack(spacing: 6) {
            if detached && navigation?.path.count == 1 {
                Text(status.deviceTitle).font(.headline)
                Spacer()
                Text(page == .ssh ? sshSummary : gitSummary).font(.callout).foregroundStyle(.secondary)
            } else {
                Button { navigation?.back() } label: {
                    Label("返回", systemImage: "chevron.left")
                        .padding(.horizontal, 5).frame(height: 28).contentShape(Rectangle())
                }
                Spacer()
                if !detached && page.section != nil {
                    Button { navigation?.detach() } label: {
                        Label("弹出", systemImage: "arrow.up.right.square")
                            .padding(.horizontal, 5).frame(height: 28).contentShape(Rectangle())
                    }
                    .help("在独立窗口中打开当前页")
                    .accessibilityLabel("在独立窗口中打开")
                }
            }
        }
        .buttonStyle(.borderless)
        .frame(minHeight: 28)
        .overlay {
            if !detached || navigation?.path.count != 1 {
                Text(page.title).font(.headline).allowsHitTesting(false)
            }
        }
    }

    private var deviceHeader: some View {
        let ready = status.state == "ready"
        return HStack(spacing: 8) {
            Image(systemName: ready ? "key.fill" : "key")
            Text(status.deviceTitle).font(.headline).fixedSize()
            Spacer()
            Circle().fill(ready ? Color.green : status.state == "absent" ? Color.secondary : Color.orange)
                .frame(width: 7, height: 7)
            Text(status.message).font(.callout).foregroundStyle(.secondary)
                .multilineTextAlignment(.trailing).fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 3)
        .frame(minHeight: 25)
    }

    private var gitSummary: String {
        if model.managesGit, status.gitError == nil, case .keyError = status.git { return "密钥异常" }
        return status.gitSummary(enabled: model.managesGit)
    }

    private var sshSummary: String {
        if model.sshSettings.enabled, case .keyError = status.ssh { return "密钥异常" }
        return status.sshSummary(enabled: model.sshSettings.enabled)
    }

    @ViewBuilder private var home: some View {
        if let action = status.deviceAction {
            let token = status.token
            section {
                row(action.rawValue, icon: action.icon,
                    detail: action == .enterPIN || action == .revoke ? "本次连接" : nil, arrow: false) {
                    dismissPopover()
                    model.performDeviceAction(action, token: token)
                }
                .disabled(!status.canPerformDeviceAction)
                .help(action == .revoke ? "结束本次 PIN 授权，不改变 Git 和 SSH 的开关" : action.rawValue)
            }
        }
        section {
            row("Git 签名", icon: "arrow.triangle.branch", detail: gitSummary,
                attention: status.gitError != nil || (model.managesGit && status.needsAttention(.git))) {
                navigation?.push(.git)
            }
            Divider()
            row("SSH 登录", icon: "terminal", detail: sshSummary,
                attention: model.sshSettings.enabled && status.needsAttention(.login)) {
                navigation?.push(.ssh)
            }
        }
        section {
            row("管理密钥绑定…", icon: "key.horizontal", arrow: false) {
                dismissPopover()
                model.editBindings()
            }
            .disabled(!model.canEditBindings)
            Divider()
            row("通用设置", icon: "gearshape") { navigation?.push(.settings) }
        }
        Button { NSApp.terminate(nil) } label: {
            HStack {
                rowLabel("退出", icon: "power")
                Text("⌘Q").foregroundStyle(.secondary)
            }
            .frame(height: 28).padding(.horizontal, 12)
        }
        .buttonStyle(PanelRowStyle())
        .clipShape(RoundedRectangle(cornerRadius: 7))
    }

    @ViewBuilder private var settingsPage: some View {
        section {
            if model.loginStatus == .requiresApproval {
                row("打开登录项设置…", icon: "gearshape", arrow: false) {
                    dismissPopover()
                    model.toggleLogin()
                }
            } else {
                Toggle(isOn: Binding(get: { model.loginStatus == .enabled }, set: { _ in model.toggleLogin() })) {
                    rowLabel("登录时启动", icon: "power")
                }
                .padding(.horizontal, 12).frame(height: 38)
                .toggleStyle(.switch).controlSize(.small)
            }
        }
        if let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String {
            Text("YubiKeyCodeSign \(version)").font(.callout).foregroundStyle(.secondary).padding(.leading, 3)
        }
    }

    @ViewBuilder private var gitOverview: some View {
        let token = status.token
        section {
            Toggle(isOn: Binding(get: { model.managesGit }, set: { value in
                guard model.status.consoleUnlocked, model.status.token == token else { return }
                model.setManagesGit(value)
            })) {
                rowLabel("用 YubiKey 处理 Git 签名", icon: "key")
            }
            .padding(.horizontal, 12).frame(height: 38)
            .toggleStyle(.switch).controlSize(.small)
        }
        if let error = status.gitError {
            hint(error)
            if status.state != "error" {
                Button("重试 Git 配置") { model.send(model.managesGit ? .enableGit : .disableGit) }
            }
        }
        if let notice = gitNotice { hint(notice) }
        section {
            pauseButton(.git, enabled: model.managesGit)
            Divider()
            row("查看签名记录", icon: "clock") { navigation?.push(.gitHistory) }
        }
        section {
            row("签名密钥", icon: "key.horizontal", detail: status.bindings.git?.slot.name) { navigation?.push(.gitKey) }
        }
    }

    private var gitNotice: String? {
        guard model.managesGit else { return nil }
        switch status.git {
        case .unbound: return "请在“签名密钥”中选择一把密钥。"
        case .keyError(let error), .failed(let error): return error
        case .needsPIN: return "请在首页选择“输入 PIN”，授权本次连接。"
        case .checking: return "正在检查签名密钥。"
        default: return nil
        }
    }

    @ViewBuilder private var gitKey: some View {
        keyDetails(.git, enabled: model.managesGit)
        if status.git != .unbound, let notice = gitNotice { hint(notice) }
        section {
            PanelCopyButton(title: "复制签名公钥", value: model.canEditBindings ? status.bindings.git?.publicKey : nil,
                            detail: "在 Git 仓库中配置签名和验签")
        }
        hint("是否默认给提交签名，仍由仓库的 Git 设置决定。")
    }

}

private struct GitHistoryView: View {
    typealias Events = State<[String]>
    @Events private var events: [String] = []

    var body: some View {
        HistoryView(events: events, note: "最近 20 条记录，最新在上。转交表示已选择原 SSH 签名程序。")
        Button("刷新记录", action: refresh)
            .onAppear(perform: refresh)
    }

    private func refresh() {
        events = SigningHistory.recent(in: SigningHistory.runtime).reversed().map(\.description)
    }
}

private struct HistoryView: View {
    let events: [String]
    let note: String

    var body: some View {
        ScrollView {
            Text(events.isEmpty ? "暂无记录" : events.joined(separator: "\n\n"))
                .font(.system(.callout, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12)
        }
        .frame(height: 224)
        .background(Color(nsColor: .controlBackgroundColor).opacity(0.65), in: RoundedRectangle(cornerRadius: 10))
        Text(note).font(.callout).foregroundStyle(.secondary)
    }
}
