import AppKit
import SigningShared
import XCTest
@testable import Menu
@testable import Service

final class MenuTests: XCTestCase {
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
        let ready = ServiceStatus("ready", message: "已解锁", serial: 12347446)
        model.update(String(decoding: try JSONEncoder().encode(ready), as: UTF8.self))
        XCTAssertNotNil(menu.item(withTitle: "YubiKey …7446")?.view)
        XCTAssertEqual(menu.item(withTitle: "锁定本次授权")?.isHidden, false)
        for parent in [git, ssh] {
            XCTAssertTrue(parent.view is StatusMenuRow)
            let submenu = try XCTUnwrap(parent.submenu)
            controller.menuNeedsUpdate(submenu)
            XCTAssertEqual(submenu.items.first?.title, "解锁时接管 \(parent.title)")
        }
        let quit = try XCTUnwrap(menu.item(withTitle: "退出"))
        XCTAssertEqual(quit.keyEquivalent, "q")
        XCTAssertEqual(quit.keyEquivalentModifierMask, .command)
        XCTAssertIdentical(quit.target as? NSApplication, app)
        XCTAssertEqual(quit.action, #selector(NSApplication.terminate(_:)))
        // A view attached to a window is in a tracking session. Removing the
        // lock action while tracking would shift the system highlight by one row.
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 297, height: 24),
                              styleMask: .borderless, backing: .buffered, defer: true)
        let header = try XCTUnwrap(menu.items.first?.view)
        window.contentView?.addSubview(header)
        let absent = ServiceStatus("absent", message: "等待插入")
        model.update(String(decoding: try JSONEncoder().encode(absent), as: UTF8.self))
        XCTAssertIdentical(menu.items.first?.view, header)
        XCTAssertEqual(menu.item(withTitle: "锁定本次授权")?.isEnabled, false)
        XCTAssertEqual(menu.item(withTitle: "锁定本次授权")?.isHidden, false)
        header.removeFromSuperview()
        controller.menuNeedsUpdate(menu)
        XCTAssertEqual(menu.items.first?.accessibilityLabel(), "YubiKey 等待插入")
        XCTAssertEqual(menu.items.filter { $0.view != nil }.count, 3)
        XCTAssertTrue(menu.items.filter { !$0.isHidden }.allSatisfy { $0.title != "锁定本次授权" })
        XCTAssertIdentical(menu.item(withTitle: "Git 签名"), git)
        XCTAssertIdentical(menu.item(withTitle: "SSH 登录"), ssh)
    }

    func testSharedAuthorizationAndIndependentPreferences() {
        for (state, summary) in [("starting", "正在连接"), ("absent", "待插入"), ("candidate", "待配对"),
                                 ("pin", "待解锁"), ("unavailable", "暂不可用"), ("error", "服务离线")] {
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
        for slot in [KeySlot.git, .login] {
            let name = slot.rawValue
            let cases: [(SlotStatus, String)] = [
                (.checking, "正在检查"), (.unpaired(Data([3])), "\(name) 待配对"),
                (.keyError("未找到 \(name) 密钥"), "未找到 \(name) 密钥"), (.failed("读卡器错误"), "暂不可用")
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
