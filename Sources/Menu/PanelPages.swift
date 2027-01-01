import AppKit
import ServiceManagement
import SigningShared
import SwiftUI

struct PanelPageView: View {
    @ObservedObject var model: SigningModel
    let page: MenuPage
    let surface: MenuSurface
    weak var navigation: MenuPageController?
    var detached: Bool { surface != .popover }
    var status: ServiceStatus { model.status }

    var body: some View {
        if surface == .sectionWindow {
            layout.frame(idealWidth: surface.initialWidth, maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        } else {
            layout
                .frame(width: surface.initialWidth)
                .fixedSize(horizontal: false, vertical: true)
                .onGeometryChange(for: CGFloat.self, of: { $0.size.height }) { height in
                    // Resizing an AppKit window during a SwiftUI layout pass is reentrant.
                    DispatchQueue.main.async { [weak navigation] in navigation?.updateHeight(height, for: page) }
                }
                // Keep the header in place until AppKit applies the measured height.
                .frame(minHeight: 0, maxHeight: .infinity, alignment: .top)
        }
    }

    var allowlistNotice: String? {
        switch page {
        case .gitApps: status.gitApps?.error
        case .hosts: status.login?.hostSaveError ?? (status.login?.phase == .noHosts ? nil : status.sshNotice)
        default: nil
        }
    }

    // Keep list actions visible, but allow the whole page to scroll if a warning needs extra room.
    var scrollsPage: Bool {
        guard surface == .sectionWindow else { return false }
        switch page {
        case .gitHistory, .sshHistory: return false
        case .gitApps, .hosts: return allowlistNotice != nil
        default: return true
        }
    }

    private var layout: some View {
        VStack(alignment: .leading, spacing: 10) {
            if page == .home { deviceHeader }
            else { header }
            if scrollsPage {
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) { content }
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                content
            }
        }
        .padding(detached ? 18 : 14)
    }

    @ViewBuilder private var content: some View {
        switch page {
        case .home: home
        case .git: gitOverview
        case .gitKey: gitKey
        case .gitApps: gitApps
        case .ssh: sshOverview
        case .sshKey: sshSetup
        case .hosts: hosts
        case .gitHistory: GitHistoryView(fillsWindow: surface == .sectionWindow)
        case .sshHistory:
            let events = model.sshStatus?.recent ?? SigningHistory.current.recentLogins()
            HistoryList(items: events.map(HistoryItem.init(login:)), fillsWindow: surface == .sectionWindow)
            Text("最多保留 20 条记录，登录结果由服务器决定。")
                .font(.callout).foregroundStyle(.secondary).padding(.horizontal, 3)
        case .settings: settingsPage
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
            Image(systemName: status.keySymbolName)
                .font(.system(size: 18))
                .frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(status.deviceTitle).font(.system(size: 14, weight: .semibold))
                if let serial = status.deviceSerialLine {
                    Text(serial).font(.system(size: 11)).monospacedDigit().foregroundStyle(.secondary).fixedSize()
                }
            }
            Spacer(minLength: 0)
            HStack(spacing: 5) {
                Circle().fill(ready ? Color.green : status.state == "absent" ? Color.secondary : Color.orange)
                    .frame(width: 7, height: 7)
                Text(status.message).font(.callout).foregroundStyle(.secondary)
                    .multilineTextAlignment(.trailing).fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.horizontal, 12)
        .frame(minHeight: 38)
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
            row("管理指定应用", icon: "square.grid.2x2", detail: status.gitApps?.scopeSummary,
                attention: status.gitApps?.forwardsAll == true || status.gitApps?.error != nil) {
                navigation?.push(.gitApps)
            }
            .disabled(!model.canEditGitApps)
            Divider()
            row("查看签名记录", icon: "clock") { navigation?.push(.gitHistory) }
        }
        section { keyRow(.git) }
    }

    private var gitNotice: String? {
        guard model.managesGit else { return nil }
        switch status.git {
        case .unbound: return "请在“\(MenuPage.gitKey.title)”中选择一把密钥。"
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
