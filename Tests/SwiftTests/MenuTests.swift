import SigningShared
import XCTest
@testable import Menu
@testable import Service

final class MenuTests: XCTestCase {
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
