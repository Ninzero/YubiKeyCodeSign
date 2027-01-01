import AppKit
import SigningShared
import XCTest
@testable import Menu
@testable import Service

final class MenuTests: XCTestCase {
    func testDeviceHeaderShowsModelAndFullSerialSeparately() throws {
        let event = ServiceStatus("ready", message: "已连接", deviceType: "YubiKey 5 Nano", serial: 12345678,
                                  pinAuthorization: .authorized)
        let status = try JSONDecoder().decode(ServiceStatus.self, from: JSONEncoder().encode(event))
        XCTAssertEqual(status.deviceTitle, "YubiKey 5 Nano")
        XCTAssertEqual(status.deviceSerialLine, "Serial Number: 12345678")
        XCTAssertEqual(status.deviceAction, .revoke)

        let candidate = ServiceStatus("candidate", message: "待配对", deviceType: "YubiKey 5C NFC", serial: 0)
        XCTAssertEqual(candidate.deviceTitle, "YubiKey 5C NFC")
        XCTAssertNil(candidate.deviceSerialLine)
        XCTAssertNil(ServiceStatus("absent", message: "等待插入").deviceSerialLine)
    }

    @MainActor func testApplicationMenuKeepsEditorShortcutsWithoutASettingsCommand() throws {
        _ = NSApplication.shared
        let menu = YubiKeyCodeSignApp.makeMainMenu()
        let commands = menu.items.compactMap(\.submenu).flatMap(\.items)
        XCTAssertFalse(commands.contains { $0.keyEquivalent == "," })
        let shortcuts = ["x": "cut:", "c": "copy:", "v": "paste:", "a": "selectAll:",
                         "z": "undo:", "w": "performClose:", "q": "terminate:"]
        for (key, action) in shortcuts {
            let item = try XCTUnwrap(commands.first { $0.keyEquivalent == key && $0.keyEquivalentModifierMask == .command })
            XCTAssertEqual(item.action, NSSelectorFromString(action))
            XCTAssertNil(item.target, "The first responder should handle ⌘\(key).")
        }
        let redo = try XCTUnwrap(commands.first { $0.keyEquivalent == "z" && $0.keyEquivalentModifierMask == [.command, .shift] })
        XCTAssertEqual(redo.action, NSSelectorFromString("redo:"))
    }

    func testHomeActionTracksDeviceAndAuthorization() {
        XCTAssertNil(ServiceStatus("absent", message: "").deviceAction)
        XCTAssertEqual(ServiceStatus("candidate", message: "").deviceAction, .pair)
        XCTAssertFalse(ServiceStatus("candidate", message: "").canPerformDeviceAction)
        XCTAssertTrue(ServiceStatus("candidate", message: "", certificate: "test").canPerformDeviceAction)
        XCTAssertEqual(ServiceStatus("unavailable", message: "").deviceAction, .retry)
        XCTAssertEqual(ServiceStatus("error", message: "").deviceAction, .restart)
        XCTAssertNil(ServiceStatus("ready", message: "").deviceAction)
        let locked = ServiceStatus("ready", message: "", consoleUnlocked: false, pinAuthorization: .authorized)
        XCTAssertEqual(locked.deviceAction, .revoke)
        XCTAssertFalse(locked.canPerformDeviceAction)
    }

    @MainActor func testKeySymbolFollowsPINAuthorizationOnTheSameConnection() throws {
        let model = SigningModel()
        func check(_ grant: PINAuthorization, _ symbol: String, state: String = "ready") throws {
            let status = ServiceStatus(state, token: "A", message: "", pinAuthorization: grant)
            model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
            XCTAssertEqual(model.status.keySymbolName, symbol)
        }
        try check(.idle, "key")
        try check(.authorizing, "key")
        try check(.authorized, "key.fill")
        try check(.idle, "key")
        try check(.authorized, "key.fill")
        try check(.authorized, "key", state: "absent")
    }

    @MainActor private func withMenu(_ run: (SigningModel, NSView, MenuPageController) throws -> Void) throws {
        _ = NSApplication.shared
        let model = SigningModel()
        let anchor = NSWindow(contentRect: NSRect(x: 120, y: 562, width: 50, height: 24),
                              styleMask: .borderless, backing: .buffered, defer: false)
        let button = try XCTUnwrap(anchor.contentView)
        anchor.orderFront(nil)
        defer {
            model.menuPanel.closeAll()
            anchor.orderOut(nil)
        }
        model.menuPanel.toggle(for: model, relativeTo: button)
        let popover = try XCTUnwrap(model.menuPanel.popover)
        popover.animates = false
        let controller = try XCTUnwrap(popover.contentViewController as? MenuPageController)
        XCTAssertTrue(popover.isShown)
        XCTAssertEqual(popover.behavior, .transient)
        XCTAssertEqual(controller.path, [.home])
        try run(model, button, controller)
    }

    @MainActor func testMenuUsesOnePopoverAcrossPagesAndResetsAfterDismissal() throws {
        try withMenu { model, button, controller in
            let menu = model.menuPanel
            let popover = try XCTUnwrap(menu.popover)
            let initial = try XCTUnwrap(controller.view.window)
            controller.detach()
            XCTAssertTrue(menu.windows.isEmpty)
            for page in [MenuPage.ssh, .sshKey, .hosts] { controller.push(page) }
            XCTAssertEqual(controller.path, [.home, .ssh, .sshKey, .hosts])
            controller.back()
            XCTAssertEqual(controller.page, .sshKey)
            controller.back()
            controller.back()
            controller.push(.settings)
            controller.detach()
            XCTAssertTrue(menu.windows.isEmpty)
            controller.back()
            controller.push(.git)
            controller.push(.gitKey)
            XCTAssertEqual(controller.path, [.home, .git, .gitKey])
            XCTAssertIdentical(menu.popover, popover)
            XCTAssertIdentical(controller.view.window, initial)
            popover.performClose(nil)
            XCTAssertNil(menu.popover)
            menu.toggle(for: model, relativeTo: button)
            let reopened = try XCTUnwrap(menu.popover)
            reopened.animates = false
            XCTAssertEqual((reopened.contentViewController as? MenuPageController)?.path, [.home])
            menu.toggle(for: model, relativeTo: button)
            XCTAssertNil(menu.popover)
        }
    }

    @MainActor func testDetachedSectionsPreserveIndependentPathsAndReuseWindows() throws {
        try withMenu { model, button, controller in
            let menu = model.menuPanel
            @MainActor func reopen() throws -> MenuPageController {
                menu.toggle(for: model, relativeTo: button)
                let popover = try XCTUnwrap(menu.popover)
                popover.animates = false
                let root = try XCTUnwrap(popover.contentViewController as? MenuPageController)
                XCTAssertEqual(root.page, .home)
                return root
            }
            controller.push(.ssh)
            controller.push(.sshKey)
            controller.push(.hosts)
            controller.detach()
            XCTAssertNil(menu.popover)
            let window = try XCTUnwrap(menu.windows[.ssh])
            let ssh = try XCTUnwrap(window.contentViewController as? MenuPageController)
            XCTAssertTrue(window.isVisible)
            XCTAssertFalse(window.hidesOnDeactivate)
            XCTAssertEqual(ssh.path, [.ssh, .sshKey, .hosts])
            let git = try reopen()
            git.push(.git)
            git.push(.gitApps)
            git.detach()
            XCTAssertEqual(menu.windows.count, 2)
            let apps = try XCTUnwrap(menu.windows[.git]?.contentViewController as? MenuPageController)
            XCTAssertEqual(apps.path, [.git, .gitApps])
            XCTAssertEqual(apps.page.title, "指定应用")
            apps.back()
            XCTAssertEqual(apps.page, .git)
            XCTAssertEqual(ssh.page, .hosts)
            try reopen().push(.ssh)
            XCTAssertIdentical(menu.windows[.ssh], window)
            XCTAssertNil(menu.popover)
            ssh.back()
            XCTAssertEqual(ssh.page, .sshKey)
            ssh.back()
            XCTAssertEqual(ssh.page, .ssh)
            ssh.back()
            XCTAssertNil(menu.windows[.ssh])
            XCTAssertNotNil(menu.windows[.git])
            let locked = ServiceStatus("ready", message: "", consoleUnlocked: false)
            model.update(String(decoding: try JSONEncoder().encode(locked), as: UTF8.self))
            XCTAssertTrue(menu.windows.isEmpty)
        }
    }

    @MainActor func testDetachedWindowsKeepIndependentSizesAcrossNavigationAndReopening() throws {
        try withMenu { model, button, _ in
            let menu = model.menuPanel
            @MainActor func detach(_ section: MenuPage) throws -> NSWindow {
                if menu.popover == nil { menu.toggle(for: model, relativeTo: button) }
                let popover = try XCTUnwrap(menu.popover)
                popover.animates = false
                XCTAssertEqual(popover.contentSize.width, 346)
                let controller = try XCTUnwrap(popover.contentViewController as? MenuPageController)
                controller.push(section)
                controller.detach()
                let window = try XCTUnwrap(menu.windows[section])
                XCTAssertTrue(window.styleMask.contains(.resizable))
                return window
            }
            @MainActor func check(_ window: NSWindow, size: NSSize) throws {
                window.layoutIfNeeded()
                let container = try XCTUnwrap(window.contentView)
                XCTAssertEqual(window.contentLayoutRect.size, size)
                XCTAssertEqual(container.bounds.size, size)
                XCTAssertFalse(container.subviews.isEmpty)
                for page in container.subviews { XCTAssertEqual(page.frame.size, size) }
            }

            let git = try detach(.git)
            let ssh = try detach(.ssh)
            let small = NSSize(width: 360, height: 220)
            let large = NSSize(width: 620, height: 460)
            XCTAssertEqual(git.contentMinSize, small)
            XCTAssertEqual(ssh.contentMinSize, small)
            git.setContentSize(small)
            ssh.setContentSize(large)
            try check(git, size: small)
            try check(ssh, size: large)

            let pages = try XCTUnwrap(ssh.contentViewController as? MenuPageController)
            pages.push(.sshKey)
            ssh.setContentSize(small)
            try check(ssh, size: small)
            pages.back()
            ssh.setContentSize(large)
            pages.stop()
            try check(ssh, size: large)
            try check(git, size: small)

            menu.closeAll()
            try check(detach(.ssh), size: large)
            try check(detach(.git), size: small)
        }
    }

    @MainActor func testWindowFallbackClosesOnLockDeviceChangeAndLossOfService() throws {
        _ = NSApplication.shared
        let model = SigningModel()
        let panel = model.menuPanel
        defer { panel.closeAll() }
        let missingAnchor = NSView()
        func update(_ token: String, unlocked: Bool = true, state: String = "ready") throws {
            let status = ServiceStatus(state, token: token, message: "", consoleUnlocked: unlocked)
            model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
        }
        try update("A")
        panel.toggle(for: model, relativeTo: missingAnchor)
        let window = try XCTUnwrap(panel.windows[.home])
        XCTAssertFalse(window.styleMask.contains(.resizable))
        (window.contentViewController as? MenuPageController)?.push(.ssh)
        try update("A")
        XCTAssertIdentical(panel.windows[.home], window)
        try update("A", unlocked: false)
        XCTAssertNil(panel.windows[.home])
        XCTAssertFalse(window.isVisible)
        panel.toggle(for: model, relativeTo: missingAnchor)
        XCTAssertNil(panel.windows[.home])
        try update("A")
        panel.toggle(for: model, relativeTo: missingAnchor)
        XCTAssertEqual((panel.windows[.home]?.contentViewController as? MenuPageController)?.page, .home)
        XCTAssertNotNil(panel.windows[.home])
        try update("B")
        XCTAssertNil(panel.windows[.home])
        panel.toggle(for: model, relativeTo: missingAnchor)
        XCTAssertNotNil(panel.windows[.home])
        try update("B", state: "error")
        XCTAssertNil(panel.windows[.home])
    }

    func testSSHOverviewGuidesSetupWithoutHidingKeyNotices() {
        var login = LoginStatus()
        func overview(_ slot: SlotStatus) -> String? {
            ServiceStatus("ready", message: "", ssh: slot, login: login).sshOverviewNotice
        }
        XCTAssertTrue(overview(.unbound)?.contains("登录密钥") == true)
        XCTAssertTrue(overview(.needsPIN)?.contains("输入 PIN") == true)
        let paired = SlotStatus.paired(Data([1]))
        XCTAssertTrue(overview(paired)?.contains("登录密钥") == true)
        XCTAssertTrue(overview(paired)?.contains("复制 SSH 配置行") == true)
        login.phase = .ready(hostCount: 1)
        XCTAssertNil(overview(paired))
    }

    func testSSHPanelPreservesHostWarningsAndKeyErrors() {
        var login = LoginStatus()
        func notice(_ slot: SlotStatus = .paired(Data([1]))) -> String? {
            ServiceStatus("ready", message: "", ssh: slot, login: login).sshNotice
        }
        XCTAssertTrue(notice()?.contains("添加") == true)
        login.phase = .confirmHosts
        XCTAssertTrue(notice()?.contains("重新保存") == true)
        login.phase = .failed("无法验证白名单")
        XCTAssertEqual(notice(), "无法验证白名单")
        login.phase = .ready(hostCount: 2)
        XCTAssertNil(notice())
        login.needsConfigUpdate = true
        XCTAssertTrue(notice()?.contains("服务器指纹") == true)
        XCTAssertEqual(notice(.failed("无法读取 9A")), "无法读取 9A")
        XCTAssertEqual(notice(.keyError("密钥不匹配")), "密钥不匹配")
    }

    func testSharedAuthorizationAndIndependentPreferences() {
        for (state, summary) in [("starting", "正在连接"), ("absent", "待插入"), ("candidate", "待配对"),
                                 ("unavailable", "暂不可用"), ("error", "服务离线")] {
            let status = ServiceStatus(state, message: "")
            XCTAssertEqual(status.gitSummary(enabled: true), summary)
            XCTAssertEqual(status.sshSummary(enabled: true), summary)
            XCTAssertEqual(status.gitSummary(enabled: false), "未接管")
            XCTAssertEqual(status.sshSummary(enabled: false), "未接管")
            XCTAssertEqual(status.deviceTitle, "YubiKey")
        }
        var login = LoginStatus()
        login.phase = .ready(hostCount: 2)
        let sshOnly = ServiceStatus("ready", message: "已解锁", serial: 12345678, ssh: .paired(Data([1])), login: login)
        XCTAssertEqual(sshOnly.deviceTitle, "YubiKey")
        XCTAssertEqual(sshOnly.deviceSerialLine, "Serial Number: 12345678")
        XCTAssertEqual(sshOnly.gitSummary(enabled: false), "未接管")
        XCTAssertEqual(sshOnly.gitSummary(enabled: true), "正在检查")
        XCTAssertEqual(sshOnly.sshSummary(enabled: true), "就绪 · 2 台主机")
        let gitOnly = ServiceStatus("ready", message: "已解锁", git: .paired(Data([2])))
        XCTAssertEqual(gitOnly.gitSummary(enabled: true), "已接管")
        XCTAssertEqual(gitOnly.gitSummary(enabled: false), "正在停止接管")
        XCTAssertEqual(gitOnly.sshSummary(enabled: false), "未接管")
        let failed = ServiceStatus("ready", message: "已解锁", gitError: "配置写入失败", ssh: .paired(Data([1])), login: login)
        XCTAssertEqual(failed.gitSummary(enabled: true), "配置异常")
        XCTAssertEqual(failed.sshSummary(enabled: true), "就绪 · 2 台主机")
    }

    func testSSHPhaseSurvivesServiceMessageAndLeavesGitActive() throws {
        let cases: [(LoginStatus.Phase, String)] = [
            (.confirmHosts, "待确认白名单"), (.noHosts, "待添加主机"), (.ready(hostCount: 16), "就绪 · 16 台主机"),
            (.readyAll, "就绪 · 全部主机"),
            (.paused, "锁屏已暂停"), (.failed("白名单校验失败"), "暂不可用")
        ]
        for (phase, summary) in cases {
            var login = LoginStatus()
            login.phase = phase
            let sent = ServiceStatus("ready", message: "已解锁", git: .paired(Data([2])), ssh: .paired(Data([1])), login: login)
            let status = try JSONDecoder().decode(ServiceStatus.self, from: JSONEncoder().encode(sent))
            XCTAssertEqual(status, sent)
            XCTAssertEqual(status.gitSummary(enabled: true), "已接管")
            XCTAssertEqual(status.sshSummary(enabled: true), summary)
            XCTAssertEqual(status.sshSummary(enabled: false), "未接管")
            XCTAssertEqual(status.login?.ready, phase == .ready(hostCount: 16) || phase == .readyAll)
        }
    }

    func testHostScopeDescribesActivePolicyIndependentlyOfSavedNames() {
        var login = LoginStatus()
        var edit = LoginHostEdit(session: UUID(), text: "")
        XCTAssertEqual(login.scopeSummary, "未添加主机")
        XCTAssertTrue(edit.scopeDescription.contains("名单为空"))
        edit.scope = .all
        login.phase = .readyAll
        XCTAssertEqual(login.scopeSummary, "全部主机")
        XCTAssertTrue(edit.scopeDescription.contains("无需添加主机"))
        edit.text = "saved.example"
        XCTAssertTrue(edit.scopeDescription.contains("暂不生效"))
        login.editor = edit
        let status = ServiceStatus("ready", message: "", ssh: .paired(Data([1])), login: login)
        XCTAssertFalse(status.needsAttention(.login))
        XCTAssertNil(status.sshOverviewNotice)
        edit.scope = .listed
        login.phase = .ready(hostCount: 1)
        XCTAssertEqual(login.scopeSummary, "1 台")
        XCTAssertTrue(edit.scopeDescription.contains("精确匹配"))
    }

    @MainActor func testScopeSwitchWaitsForHostEditorAndEditSession() throws {
        let app = NSApplication.shared
        // Enable the master switch for this test process without saving preferences.
        let defaults = UserDefaults.standard, domain = UserDefaults.argumentDomain
        let original = defaults.volatileDomain(forName: domain)
        var settings = LoginSettings()
        settings.enabled = true
        var arguments = original
        arguments["sshLoginSettings"] = try JSONEncoder().encode(settings)
        defaults.setVolatileDomain(arguments, forName: domain)
        defer { defaults.setVolatileDomain(original, forName: domain) }

        let model = SigningModel()
        let key = try binding(.authentication, pin: .once)
        var login = LoginStatus()
        login.phase = .readyAll
        login.editor = LoginHostEdit(session: UUID(), text: "build.example", scope: .all)
        func emit(unlocked: Bool = true) throws {
            let status = ServiceStatus("ready", token: "A", message: "", ssh: .paired(key.key), login: login,
                                       bindings: KeyBindings(login: key), consoleUnlocked: unlocked)
            model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
        }
        try emit()
        XCTAssertTrue(model.canChangeSSHScope)
        model.editSSHHosts()
        let editor = try XCTUnwrap(app.windows.first { $0.title == "SSH 服务器白名单" && $0.isVisible })
        defer { editor.close() }
        XCTAssertFalse(model.canChangeSSHScope)
        editor.close()
        XCTAssertTrue(model.canChangeSSHScope)
        login.savingHosts = true
        try emit()
        XCTAssertFalse(model.canChangeSSHScope)
        login.savingHosts = false
        try emit()
        XCTAssertTrue(model.canChangeSSHScope)
        model.editSSHHosts()
        login.editor = nil
        try emit(unlocked: false)
        XCTAssertFalse(model.canChangeSSHScope)
        XCTAssertFalse(app.windows.contains { $0.title == "SSH 服务器白名单" && $0.isVisible })
    }

    func testEitherSlotMayNeedAttentionWithoutBlockingTheOther() throws {
        var login = LoginStatus()
        login.phase = .ready(hostCount: 1)
        for slot in KeyPurpose.allCases {
            let cases: [(SlotStatus, String)] = [
                (.checking, "正在检查"), (.unbound, "待绑定"), (.needsPIN, "待输入 PIN"),
                (.keyError("未找到 8B 密钥"), "未找到 8B 密钥"), (.failed("读卡器错误"), "暂不可用")
            ]
            for (phase, summary) in cases {
                let sent = ServiceStatus("ready", message: "已解锁", git: slot == .git ? phase : .paired(Data([2])),
                                         ssh: slot == .login ? phase : .paired(Data([1])), login: slot == .git ? login : nil)
                let status = try JSONDecoder().decode(ServiceStatus.self, from: JSONEncoder().encode(sent))
                XCTAssertEqual(status[slot], phase)
                XCTAssertEqual(status.gitSummary(enabled: true), slot == .git ? summary : "已接管")
                XCTAssertEqual(status.sshSummary(enabled: true), slot == .login ? summary : "就绪 · 1 台主机")
                XCTAssertEqual(status.needsAttention(slot), phase != .checking)
                XCTAssertNil(status[slot]?.pairedKey)
            }
        }
    }

    private func binding(_ slot: PIVSlot, pin: PINPolicy, byte: UInt8 = 0x41) throws -> KeyBinding {
        let blob = SSHWire.field(Data("ssh-ed25519".utf8)) + SSHWire.field(Data(repeating: byte, count: 32))
        return try XCTUnwrap(KeyBinding(slot: slot, key: blob, pin: pin, touch: .never))
    }

    func testDuplicatePublicKeysKeepSeparateSlotPolicies() throws {
        let strict = try binding(.signature, pin: .always)
        let other = try binding(.retired1, pin: .never)
        let different = try binding(.cardAuth, pin: .never, byte: 0x42)
        let slots = [strict, other, different].map { SlotInfo(slot: $0.slot, binding: $0) }
        let status = ServiceStatus("ready", message: "", bindings: KeyBindings(git: strict), slots: slots)
        XCTAssertEqual(status.otherSlots(for: strict), [.retired1])
        XCTAssertEqual(status.otherSlots(for: other), [.signature])
        XCTAssertTrue(status.otherSlots(for: different).isEmpty)
        XCTAssertEqual(status.bindings.git?.pin, .always)
    }

    func testGitLockPreferencePreservesExistingUsersAndSurvivesDisablingGit() throws {
        let domain = "YubiKeyCodeSignTests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: domain))
        defer { defaults.removePersistentDomain(forName: domain) }
        let initial = GitSettings(defaults: defaults)
        XCTAssertFalse(initial.enabled)
        XCTAssertTrue(initial.allowLocked)
        XCTAssertEqual(initial.allowLocked, LoginSettings().allowLocked)

        defaults.set(true, forKey: "manageGitSigning")
        var settings = GitSettings(defaults: defaults)
        XCTAssertTrue(settings.enabled)
        XCTAssertTrue(settings.allowLocked)
        settings.allowLocked = false
        settings.save(to: defaults)
        XCTAssertEqual(GitSettings(defaults: defaults), settings)
        settings.enabled = false
        settings.save(to: defaults)
        settings = GitSettings(defaults: defaults)
        XCTAssertFalse(settings.enabled)
        XCTAssertFalse(settings.allowLocked)
        settings.enabled = true
        let command = Control(.configureGit, token: "", gitSettings: settings)
        let decoded = try JSONDecoder().decode(Control.self, from: JSONEncoder().encode(command))
        XCTAssertEqual(decoded.gitSettings, GitSettings(enabled: true, allowLocked: false))
        XCTAssertNil(decoded.loginSettings)
    }

    @MainActor func testGitLockSwitchRejectsChangesAfterLockOrDeviceChange() throws {
        let model = SigningModel()
        func emit(_ token: String, unlocked: Bool) throws {
            let status = ServiceStatus("ready", token: token, message: "", consoleUnlocked: unlocked)
            model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
        }
        try emit("A", unlocked: true)
        let page = PanelPageView(model: model, page: .git, surface: .popover)
        var changes: [GitSettings] = []
        let switches = page.preferenceBinding(\.gitSettings) { changes.append($0) }
        var next = model.gitSettings
        next.allowLocked.toggle()
        switches.allowLocked.wrappedValue = next.allowLocked
        XCTAssertEqual(changes, [next])
        try emit("A", unlocked: false)
        switches.allowLocked.wrappedValue = next.allowLocked
        try emit("B", unlocked: true)
        switches.allowLocked.wrappedValue = next.allowLocked
        XCTAssertEqual(changes, [next])
    }

    func testSharedKeyHonorsIndependentLockPreferencesAndPINPolicy() throws {
        for policy in PINPolicy.allCases {
            let key = try binding(.authentication, pin: policy)
            let bindings = KeyBindings(git: key, login: key)
            let locked = ServiceStatus("ready", message: "", git: .paired(key.key), ssh: .paired(key.key),
                                       bindings: bindings, consoleUnlocked: false)
            let unlocked = ServiceStatus("ready", message: "", git: .paired(key.key), bindings: bindings)
            for allowGit in [false, true] {
                let git = GitSettings(enabled: true, allowLocked: allowGit)
                let canSign = allowGit && policy != .always
                XCTAssertEqual(locked.gitSummary(enabled: true, allowLocked: allowGit), canSign ? "已接管" : "锁屏已暂停")
                XCTAssertEqual(unlocked.gitSummary(enabled: true, allowLocked: allowGit), "已接管")
                for allowLogin in [false, true] {
                    var login = LoginSettings()
                    login.enabled = true
                    login.allowLocked = allowLogin
                    XCTAssertEqual(key.allowsLockedUse(for: .git, git: git, login: login), canSign)
                    XCTAssertEqual(key.allowsLockedUse(for: .login, git: git, login: login), allowLogin && policy != .always)
                }
            }
        }
    }

    @MainActor func testDynamicBindingAndRequestAreLimitedToTheirPurpose() throws {
        _ = NSApplication.shared
        let model = SigningModel()
        let git = try binding(.retired10, pin: .once)
        let ssh = try binding(.signature, pin: .always, byte: 0x42)
        let touch = UserInteraction(.sshLogin("test@example.org"))
        let status = ServiceStatus("ready", token: "A", message: "已连接", serial: 12347446, git: .needsPIN,
                                   ssh: .paired(ssh.key), bindings: KeyBindings(git: git, login: ssh), interaction: touch)
        XCTAssertEqual(status.gitSummary(enabled: true), "待输入 PIN")
        XCTAssertEqual(status.sshSummary(enabled: true), "等待触摸")
        model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
        XCTAssertEqual(model.status.bindings.git?.slot.name, "8B")
        XCTAssertEqual(model.status.bindings.git?.policy, "PIN Once · Touch Never")
        XCTAssertEqual(model.status.deviceAction, .enterPIN)
        XCTAssertFalse(model.status.canPerformDeviceAction)
        XCTAssertEqual(model.status.bindings.login, ssh)
        XCTAssertNil(model.status.sshNotice)
        XCTAssertNil(model.status.pauseOperation(for: .git, enabled: true))
        XCTAssertEqual(model.status.pauseOperation(for: .login, enabled: true), .pause)
        let paused = ServiceStatus("ready", token: "A", message: "已连接", git: .needsPIN, ssh: .paused,
                                   bindings: status.bindings)
        model.update(String(decoding: try JSONEncoder().encode(paused), as: UTF8.self))
        XCTAssertTrue(model.status.canEnterPIN)
        XCTAssertFalse(NSApp.windows.contains { $0.title == "请触摸 YubiKey" && $0.isVisible })
    }

    @MainActor func testAuthorizationActionFollowsTheGrantWhilePausesStayIndependent() throws {
        _ = NSApplication.shared
        let model = SigningModel()
        let key = try binding(.signature, pin: .once)
        let bindings = KeyBindings(git: key, login: key)
        func emit(_ signing: SlotStatus, _ login: SlotStatus, _ grant: PINAuthorization) throws {
            let status = ServiceStatus("ready", token: "A", message: "已连接", git: signing, ssh: login,
                                       bindings: bindings, pinAuthorization: grant)
            model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
            XCTAssertEqual(model.status.pinAuthorization, grant)
            XCTAssertTrue(model.canEditBindings)
        }
        try emit(.needsPIN, .needsPIN, .idle)
        XCTAssertEqual(model.status.deviceAction, .enterPIN)
        XCTAssertTrue(model.status.canPerformDeviceAction)
        XCTAssertNil(model.status.pauseOperation(for: .git, enabled: true))
        XCTAssertNil(model.status.pauseOperation(for: .login, enabled: true))
        XCTAssertTrue(model.status.sshNotice?.contains("输入 PIN") == true)
        try emit(.needsPIN, .needsPIN, .authorizing)
        XCTAssertFalse(model.status.canPerformDeviceAction) // Waiting for verification, no live window.
        try emit(.paired(key.key), .paired(key.key), .authorized)
        XCTAssertEqual(model.status.deviceAction, .revoke)
        XCTAssertTrue(model.status.canPerformDeviceAction)
        let gitPreference = model.gitSettings
        let sshPreference = model.sshSettings
        try emit(.paused, .paired(key.key), .authorized)
        XCTAssertEqual(model.status.pauseOperation(for: .git, enabled: true), .resume)
        XCTAssertEqual(model.status.pauseOperation(for: .login, enabled: true), .pause)
        XCTAssertEqual(model.status.gitSummary(enabled: true), "已暂停")
        XCTAssertNil(model.status.pauseOperation(for: .git, enabled: false))
        try emit(.paused, .paused, .authorized)
        XCTAssertEqual(model.status.deviceAction, .revoke)
        XCTAssertEqual(model.status.keySymbolName, "key.fill")
        XCTAssertEqual(model.status.pauseOperation(for: .login, enabled: true), .resume)
        XCTAssertNil(model.status.pauseOperation(for: .login, enabled: false))
        try emit(.paused, .paused, .idle)
        XCTAssertEqual(model.status.deviceAction, .enterPIN)
        XCTAssertTrue(model.status.canPerformDeviceAction)
        try emit(.needsPIN, .paused, .idle)
        XCTAssertEqual(model.status.gitSummary(enabled: true), "待输入 PIN")
        XCTAssertEqual(model.status.sshSummary(enabled: true), "已暂停")
        XCTAssertEqual(model.gitSettings, gitPreference)
        XCTAssertEqual(model.sshSettings, sshPreference)
    }

    @MainActor func testNonCachingKeysDoNotOfferASharedPINAction() throws {
        _ = NSApplication.shared
        let model = SigningModel()
        for policy: PINPolicy in [.always, .never] {
            let key = try binding(.signature, pin: policy)
            for slot: SlotStatus in [.paired(key.key), .paused] {
                let status = ServiceStatus("ready", message: "已连接", git: slot, bindings: KeyBindings(git: key))
                model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
                XCTAssertNil(model.status.deviceAction)
                XCTAssertEqual(model.status.keySymbolName, "key")
                XCTAssertNotNil(model.status.pauseOperation(for: .git, enabled: true))
            }
        }
    }

    @MainActor func testPairingOpensOneEditorAndRevocationClosesIt() throws {
        let app = NSApplication.shared
        let model = SigningModel()
        defer { model.closeBindings() }
        let key = try binding(.keyManagement, pin: .always)
        let slots = [SlotInfo(slot: key.slot, binding: key)]
        let id = UUID()
        func emit(_ state: String, token: String, bindings: KeyBindings = .init(), unlocked: Bool = true) throws {
            let status = ServiceStatus(state, token: token, message: "", serial: 12347446, bindings: bindings,
                                       slots: slots, inventoryID: id, consoleUnlocked: unlocked)
            model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
        }
        func editors() -> [NSWindow] {
            app.windows.filter { $0.title == "管理密钥绑定 · YubiKey 12347446" && $0.isVisible }
        }
        try emit("candidate", token: "A")
        XCTAssertTrue(editors().isEmpty)
        try emit("ready", token: "B")
        let window = try XCTUnwrap(editors().first)
        try emit("ready", token: "B")
        model.editBindings()
        XCTAssertEqual(editors().count, 1)
        XCTAssertIdentical(editors().first, window)
        let saved = KeyBindings(git: key, login: key)
        try emit("ready", token: "B", bindings: saved)
        XCTAssertTrue(editors().isEmpty)
        model.editBindings()
        XCTAssertEqual(editors().count, 1)
        try emit("ready", token: "B", bindings: saved, unlocked: false)
        XCTAssertTrue(editors().isEmpty)
        try emit("ready", token: "C", bindings: saved)
        XCTAssertTrue(editors().isEmpty)
    }

    func testDraftPreservesUnreadableBindingAndRejectsStaleInventoryOrPolicy() throws {
        let old = try binding(.signature, pin: .once)
        let new = try binding(.retired20, pin: .always, byte: 0x42)
        let id = UUID()
        let slots = [SlotInfo(slot: old.slot, problem: "读取失败"), SlotInfo(slot: new.slot, binding: new, generated: true)]
        let status = ServiceStatus("ready", token: "A", message: "", bindings: KeyBindings(git: old),
                                   slots: slots, inventoryID: id)
        func proposal(_ login: KeyBinding, snapshot: UUID? = nil, token: String = "A") -> Control {
            Control(.bind, token: token, bindings: KeyBindings(git: old, login: login), requestID: snapshot ?? id)
        }
        XCTAssertTrue(status.canApply(proposal(new)))
        XCTAssertFalse(status.canApply(proposal(new, snapshot: UUID())))
        XCTAssertFalse(status.canApply(proposal(new, token: "B")))
        XCTAssertFalse(status.canApply(proposal(try binding(new.slot, pin: .once, byte: 0x42))))
        XCTAssertFalse(status.canApply(proposal(try binding(new.slot, pin: .always, byte: 0x43))))
        XCTAssertFalse(status.canApply(proposal(old)))
        XCTAssertTrue(slots[0].menuTitle.contains("读取失败"))
        XCTAssertTrue(slots[1].menuTitle.contains("卡内生成"))
        XCTAssertTrue(SlotInfo(slot: .retired12).menuTitle.contains("空槽位"))
        let empty = ServiceStatus("ready", token: "A", message: "", slots: slots, inventoryID: id)
        XCTAssertTrue(empty.canApply(Control(.bind, token: "A", bindings: KeyBindings(git: new, login: new), requestID: id)))
    }

    func testNeverChangesRequireMacAuthenticationAndExpiredEditCannotBeSaved() throws {
        let never = try binding(.retired1, pin: .never)
        let once = try binding(.authentication, pin: .once, byte: 0x42)
        let both = KeyBindings(git: once, login: never)
        let edit = LoginHostEdit(session: UUID(), text: "host")
        var login = LoginStatus()
        login.editor = edit
        let status = ServiceStatus("ready", token: "A", message: "", ssh: .paired(never.key), login: login, bindings: both)
        let add = Control(.bind, token: "A", bindings: both)
        let remove = Control(.bind, token: "A", bindings: KeyBindings(git: once))
        let change = Control(.bind, token: "A", bindings: KeyBindings(git: once, login: once))
        XCTAssertNotNil(ServiceStatus("ready", message: "").ownerAuthenticationReason(for: add))
        XCTAssertNotNil(status.ownerAuthenticationReason(for: remove))
        XCTAssertNotNil(status.ownerAuthenticationReason(for: change))
        XCTAssertNotNil(status.ownerAuthenticationReason(for: Control(.pair, token: "A")))
        XCTAssertNil(status.ownerAuthenticationReason(for: Control(.bind, token: "A", bindings: KeyBindings(login: never))))
        let save = Control(.setLoginHosts, token: "A", loginHostEdit: edit)
        XCTAssertNotNil(status.ownerAuthenticationReason(for: save))
        XCTAssertTrue(status.canApply(save))
        var all = edit
        all.scope = .all
        let widen = Control(.setLoginHosts, token: "A", loginHostEdit: all)
        XCTAssertTrue(status.canApply(widen))
        XCTAssertTrue(status.ownerAuthenticationReason(for: widen)?.contains("全部 SSH 主机") == true)
        XCTAssertFalse(status.canApply(Control(.setLoginHosts, token: "A", loginHostEdit: .init(session: UUID(), text: ""))))
        let locked = ServiceStatus("ready", token: "A", message: "", ssh: .paired(never.key), login: login,
                                   bindings: both, consoleUnlocked: false)
        XCTAssertFalse(locked.canApply(save))
        XCTAssertFalse(locked.canApply(widen))
    }

    @MainActor func testGitAppEditorWorksWithoutDeviceAndClosesOnLock() throws {
        let application = NSApplication.shared
        let model = SigningModel()
        let apps = GitAppStatus(enabled: true, apps: [.init(id: "com.apple.Terminal", name: "Terminal")])
        let never = try binding(.signature, pin: .never)
        func update(unlocked: Bool) throws {
            let status = ServiceStatus("absent", token: "A", message: "等待插入", gitApps: apps,
                                       bindings: KeyBindings(git: never), consoleUnlocked: unlocked)
            model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
        }
        try update(unlocked: true)
        XCTAssertTrue(model.canEditGitApps)
        let add = Control(.setGitApps, token: "A", gitAppEdit: .update(removing: [], adding: ["test": "/Applications/Test.app"]))
        let remove = Control(.setGitApps, token: "A", gitAppEdit: .update(removing: ["com.apple.Terminal"], adding: [:]))
        let replacement = Control(.setGitApps, token: "A", gitAppEdit: .update(
            removing: ["com.apple.Terminal"], adding: ["com.apple.Terminal": "/System/Applications/Utilities/Terminal.app"]))
        let disable = Control(.setGitApps, token: "A", gitAppEdit: .enable(false))
        for edit in [add, remove, replacement, disable] {
            let command = try JSONDecoder().decode(Control.self, from: JSONEncoder().encode(edit))
            XCTAssertTrue(model.status.canApply(command))
        }
        XCTAssertFalse(model.status.canApply(Control(.setGitApps, token: "stale", gitAppEdit: .enable(false))))
        XCTAssertFalse(model.status.canApply(Control(.setGitApps, token: "A", gitAppEdit: .update(removing: ["missing"], adding: [:]))))
        XCTAssertFalse(model.status.canApply(Control(.setGitApps, token: "A", gitAppEdit: .update(removing: [], adding: [:]))))
        XCTAssertNotNil(model.status.ownerAuthenticationReason(for: add))
        XCTAssertNotNil(model.status.ownerAuthenticationReason(for: replacement))
        XCTAssertNotNil(model.status.ownerAuthenticationReason(for: disable))
        XCTAssertNil(model.status.ownerAuthenticationReason(for: remove))
        model.editGitApps()
        model.editGitApps()
        let editors = application.windows.filter { $0.title == "Git 签名应用白名单" && $0.isVisible }
        XCTAssertEqual(editors.count, 1)
        try update(unlocked: false)
        XCTAssertFalse(model.status.canApply(add))
        XCTAssertFalse(model.canEditGitApps)
        XCTAssertFalse(editors.contains(where: \.isVisible))
    }

    func testGitApplicationEntryDescribesTheActiveScope() {
        let apps = (1...3).map { GitAppStatus.App(id: "test.\($0)", name: "Client \($0)") }
        let off = GitAppStatus(enabled: false, apps: apps)
        XCTAssertEqual(off.scopeSummary, "全部应用")
        XCTAssertTrue(off.scopeDescription.contains("暂不生效"))
        XCTAssertFalse(off.forwardsAll)
        let on = GitAppStatus(enabled: true, apps: apps)
        XCTAssertEqual(on.scopeSummary, "仅 3 个")
        XCTAssertTrue(on.scopeDescription.contains("来源不明"))
        XCTAssertFalse(on.forwardsAll)
        let empty = GitAppStatus(enabled: true, apps: [])
        XCTAssertEqual(empty.scopeSummary, "全部转交")
        XCTAssertTrue(empty.scopeDescription.contains("名单为空"))
        XCTAssertTrue(empty.forwardsAll)
        XCTAssertEqual(GitAppStatus(enabled: false, apps: []).scopeSummary, "全部应用")
    }

    func testEmptyEnabledAppListDoesNotAdvertiseHardwareSigning() {
        let empty = GitAppStatus(enabled: true, apps: [])
        let status = ServiceStatus("ready", message: "", git: .paired(Data([1])), gitApps: empty)
        XCTAssertEqual(status.gitSummary(enabled: true), "待添加应用")
        XCTAssertTrue(status.needsAttention(.git))
        XCTAssertEqual(status.gitSummary(enabled: false), "正在停止接管")
        let unrestricted = ServiceStatus("ready", message: "", git: .paired(Data([1])),
                                         gitApps: GitAppStatus(enabled: false, apps: []))
        XCTAssertEqual(unrestricted.gitSummary(enabled: true), "已接管")
        XCTAssertFalse(unrestricted.needsAttention(.git))
    }

    @MainActor func testMissingSlotIsDistinctFromUnreadableKeyAndUnrelatedErrors() {
        let missing = SlotError.reading(.cardAuth, status: .referencedDataNotFound)
        XCTAssertEqual(SigningService.display(missing), "未找到 9E 密钥")
        XCTAssertEqual(SlotError.reading(.authentication, status: .referencedDataNotFound).localizedDescription, "未找到 9A 密钥")
        XCTAssertEqual(SlotError.reading(.cardAuth, status: .securityConditionNotSatisfied).localizedDescription, "无法读取 9E")
        XCTAssertEqual(SlotError.reading(.authentication, status: nil).localizedDescription, "无法读取 9A")
        XCTAssertEqual(SlotError(slot: .authentication, problem: .keyType).localizedDescription, "9A 密钥类型不支持")
        XCTAssertEqual(SlotError(slot: .cardAuth, problem: .policy).localizedDescription, "9E 密钥策略不兼容")
        XCTAssertEqual(SigningService.display(DeviceMismatch()), "设备证书或序列号与配对记录不符。")
    }
}
