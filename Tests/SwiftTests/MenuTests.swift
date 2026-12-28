import AppKit
import SigningShared
import XCTest
@testable import Menu
@testable import Service

final class MenuTests: XCTestCase {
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

    @MainActor func testStatusRowsUseTheRightEdgeAndLeaveRoomForSubmenuArrows() throws {
        _ = NSApplication.shared
        let device = NSMenuItem()
        device.setStatus("YubiKey …7446", "已解锁", symbol: "key", attention: false)
        let ssh = NSMenuItem()
        ssh.submenu = NSMenu()
        ssh.setStatus("SSH 登录", "就绪 · 16 台主机", symbol: "terminal", attention: false)
        let header = try XCTUnwrap(device.view)
        let row = try XCTUnwrap(ssh.view)
        XCTAssertEqual(header.frame.width, 297)
        XCTAssertEqual(row.frame.width, header.frame.width)
        XCTAssertNil(row.hitTest(NSPoint(x: 30, y: 10)))
        for width: CGFloat in [297, 390] {
            for view in [header, row] {
                view.setFrameSize(NSSize(width: width, height: view.frame.height))
                view.layoutSubtreeIfNeeded()
            }
            let state = try XCTUnwrap(header.subviews.compactMap { $0 as? NSTextField }.last)
            let fields = row.subviews.compactMap { $0 as? NSTextField }
            let title = try XCTUnwrap(fields.first)
            let detail = try XCTUnwrap(fields.last)
            let arrow = try XCTUnwrap(row.subviews.compactMap { $0 as? NSImageView }.last)
            XCTAssertEqual(detail.alignment, .right)
            XCTAssertEqual(state.alignment, .right)
            XCTAssertGreaterThan(detail.frame.minX, title.frame.maxX)
            XCTAssertLessThan(width - state.frame.maxX, 20)
            XCTAssertGreaterThan(state.frame.maxX, detail.frame.maxX)
            XCTAssertTrue((4...12).contains(arrow.frame.minX - detail.frame.maxX))
        }
        let message = String(repeating: "读卡器暂不可用，请稍后重试。", count: 4)
        device.setStatus("YubiKey …7446", message, symbol: "exclamationmark.triangle", attention: true)
        let warning = try XCTUnwrap(device.view)
        XCTAssertLessThanOrEqual(warning.frame.width, 440)
        XCTAssertGreaterThan(warning.frame.height, header.frame.height)
        XCTAssertEqual(device.accessibilityLabel(), "YubiKey …7446 \(message)")
    }

    @MainActor func testNativeMenuTracksDeviceStateAndRetainsSubmenusAndQuitShortcut() throws {
        let app = NSApplication.shared
        let model = SigningModel()
        let controller = model.signingMenu
        let menu = controller.menu
        let git = try XCTUnwrap(menu.item(withTitle: "Git 签名"))
        let ssh = try XCTUnwrap(menu.item(withTitle: "SSH 登录"))
        let ready = ServiceStatus("ready", message: "已连接", serial: 12347446, git: .needsPIN,
                                  bindings: KeyBindings(git: try binding(.signature, pin: .once)))
        model.update(String(decoding: try JSONEncoder().encode(ready), as: UTF8.self))
        XCTAssertNotNil(menu.item(withTitle: "YubiKey …7446")?.view)
        XCTAssertEqual(menu.item(withTitle: "输入 PIN")?.isHidden, false)
        XCTAssertEqual(menu.item(withTitle: "管理密钥绑定…")?.isEnabled, true)
        for parent in [git, ssh] {
            XCTAssertTrue(parent.view is StatusMenuRow)
            let submenu = try XCTUnwrap(parent.submenu)
            controller.menuNeedsUpdate(submenu)
            XCTAssertEqual(submenu.items.first?.title, "接管 \(parent.title)")
        }
        let quit = try XCTUnwrap(menu.item(withTitle: "退出"))
        XCTAssertEqual(quit.keyEquivalent, "q")
        XCTAssertEqual(quit.keyEquivalentModifierMask, .command)
        XCTAssertIdentical(quit.target as? NSApplication, app)
        XCTAssertEqual(quit.action, #selector(NSApplication.terminate(_:)))
        // A view attached to a window is in a tracking session. Removing the
        // PIN action while tracking would shift the system highlight by one row.
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 297, height: 24),
                              styleMask: .borderless, backing: .buffered, defer: true)
        let header = try XCTUnwrap(menu.items.first?.view)
        window.contentView?.addSubview(header)
        let absent = ServiceStatus("absent", message: "等待插入")
        model.update(String(decoding: try JSONEncoder().encode(absent), as: UTF8.self))
        XCTAssertIdentical(menu.items.first?.view, header)
        XCTAssertEqual(menu.item(withTitle: "输入 PIN")?.isEnabled, false)
        XCTAssertEqual(menu.item(withTitle: "输入 PIN")?.isHidden, false)
        XCTAssertEqual(menu.item(withTitle: "管理密钥绑定…")?.isEnabled, false)
        header.removeFromSuperview()
        controller.menuNeedsUpdate(menu)
        XCTAssertEqual(menu.items.first?.accessibilityLabel(), "YubiKey 等待插入")
        XCTAssertEqual(menu.items.filter { $0.view != nil }.count, 3)
        XCTAssertTrue(menu.items.filter { !$0.isHidden }.allSatisfy { $0.title != "输入 PIN" })
        XCTAssertIdentical(menu.item(withTitle: "Git 签名"), git)
        XCTAssertIdentical(menu.item(withTitle: "SSH 登录"), ssh)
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
        XCTAssertEqual(sshOnly.deviceTitle, "YubiKey …5678")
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
            XCTAssertEqual(status.login?.ready, phase == .ready(hostCount: 16))
        }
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

    func testOnlyAlreadyAuthorizedNoninteractivePINPoliciesAllowLockedUse() throws {
        for policy in PINPolicy.allCases {
            let key = try binding(.authentication, pin: policy)
            let locked = ServiceStatus("ready", message: "", git: .paired(key.key), bindings: KeyBindings(git: key),
                                       consoleUnlocked: false)
            XCTAssertEqual(locked.gitSummary(enabled: true), policy == .always ? "锁屏已暂停" : "已接管")
            for allow in [false, true] {
                XCTAssertEqual(key.allowsLockedUse(for: .git, allowLockedLogin: allow), policy != .always)
                XCTAssertEqual(key.allowsLockedUse(for: .login, allowLockedLogin: allow), policy != .always && allow)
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
        let gitOptions = model.signingMenu.slotOptions(.git)
        XCTAssertTrue(gitOptions.contains { $0.title.contains("8B · Ed25519") })
        XCTAssertTrue(gitOptions.contains { $0.title == "PIN Once · Touch Never" })
        XCTAssertFalse(gitOptions.contains { $0.title.contains("输入 PIV PIN") })
        XCTAssertEqual(model.signingMenu.menu.item(withTitle: "输入 PIN")?.isEnabled, false)
        let sshOptions = model.signingMenu.slotOptions(.login)
        XCTAssertTrue(sshOptions.contains { $0.title.contains("9C · Ed25519") })
        XCTAssertFalse(sshOptions.contains { $0.title == "输入 PIV PIN…" })
        XCTAssertFalse(model.signingMenu.pauseCommand(.git, enabled: true).isEnabled)
        XCTAssertTrue(model.signingMenu.pauseCommand(.login, enabled: true).isEnabled)
        let paused = ServiceStatus("ready", token: "A", message: "已连接", git: .needsPIN, ssh: .paused,
                                   bindings: status.bindings)
        model.update(String(decoding: try JSONEncoder().encode(paused), as: UTF8.self))
        XCTAssertEqual(model.signingMenu.menu.item(withTitle: "输入 PIN")?.isEnabled, true)
        XCTAssertFalse(NSApp.windows.contains { $0.title == "请触摸 YubiKey" && $0.isVisible })
    }

    @MainActor func testAuthorizationActionFollowsTheGrantWhilePausesStayInTheirSubmenus() throws {
        _ = NSApplication.shared
        let model = SigningModel()
        let controller = model.signingMenu
        let menu = controller.menu
        let key = try binding(.signature, pin: .once)
        let bindings = KeyBindings(git: key, login: key)
        let git = try XCTUnwrap(menu.item(withTitle: "Git 签名")?.submenu)
        let ssh = try XCTUnwrap(menu.item(withTitle: "SSH 登录")?.submenu)
        func emit(_ signing: SlotStatus, _ login: SlotStatus, _ grant: PINAuthorization) throws {
            let status = ServiceStatus("ready", token: "A", message: "已连接", git: signing, ssh: login,
                                       bindings: bindings, pinAuthorization: grant)
            model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
            controller.menuNeedsUpdate(git)
            controller.menuNeedsUpdate(ssh)
            XCTAssertFalse(menu.items.contains { $0.title.contains("暂停") || $0.title.contains("恢复") })
            XCTAssertEqual(model.status.pinAuthorization, grant)
            XCTAssertTrue(model.canEditBindings)
        }
        try emit(.needsPIN, .needsPIN, .idle)
        let action = try XCTUnwrap(menu.item(withTitle: "输入 PIN"))
        XCTAssertTrue(action.isEnabled)
        for submenu in [git, ssh] {
            XCTAssertEqual(submenu.item(withTitle: "暂停接管")?.isEnabled, false)
            XCTAssertNil(submenu.item(withTitle: "输入 PIN"))
        }
        try emit(.needsPIN, .needsPIN, .authorizing)
        XCTAssertFalse(action.isEnabled) // Waiting for verification, no live window.
        try emit(.paired(key.key), .paired(key.key), .authorized)
        XCTAssertIdentical(action, menu.item(withTitle: "取消授权"))
        XCTAssertTrue(action.isEnabled)
        let preferences = [git.items.first?.state, ssh.items.first?.state]
        try emit(.paused, .paired(key.key), .authorized)
        XCTAssertEqual(git.items[1].title, "恢复接管")
        XCTAssertEqual(ssh.items[1].title, "暂停接管")
        XCTAssertEqual(model.status.gitSummary(enabled: true), "已暂停")
        XCTAssertTrue(controller.pauseCommand(.git, enabled: true).isEnabled)
        XCTAssertFalse(controller.pauseCommand(.git, enabled: false).isEnabled)
        try emit(.paused, .paused, .authorized)
        XCTAssertEqual(action.title, "取消授权")
        XCTAssertEqual(ssh.items[1].title, "恢复接管")
        try emit(.paused, .paused, .idle)
        XCTAssertEqual(action.title, "输入 PIN")
        XCTAssertTrue(action.isEnabled)
        try emit(.needsPIN, .paused, .idle)
        XCTAssertEqual(model.status.gitSummary(enabled: true), "待输入 PIN")
        XCTAssertEqual(model.status.sshSummary(enabled: true), "已暂停")
        XCTAssertEqual([git.items.first?.state, ssh.items.first?.state], preferences)
    }

    @MainActor func testNonCachingKeysDoNotOfferASharedPINAction() throws {
        _ = NSApplication.shared
        let model = SigningModel()
        for policy: PINPolicy in [.always, .never] {
            let key = try binding(.signature, pin: policy)
            for slot: SlotStatus in [.paired(key.key), .paused] {
                let status = ServiceStatus("ready", message: "已连接", git: slot, bindings: KeyBindings(git: key))
                model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
                XCTAssertFalse(model.signingMenu.menu.items.contains { !$0.isHidden && ["输入 PIN", "取消授权"].contains($0.title) })
                XCTAssertTrue(model.signingMenu.pauseCommand(.git, enabled: true).isEnabled)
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
        XCTAssertFalse(status.canApply(Control(.setLoginHosts, token: "A", loginHostEdit: .init(session: UUID(), text: ""))))
        let locked = ServiceStatus("ready", token: "A", message: "", ssh: .paired(never.key), login: login,
                                   bindings: both, consoleUnlocked: false)
        XCTAssertFalse(locked.canApply(save))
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
