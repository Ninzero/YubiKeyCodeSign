import AppKit
import SigningShared
import XCTest
@testable import Menu

final class PINPanelTests: XCTestCase {
    @MainActor private func descendants(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(descendants) }

    private func binding(_ slot: PIVSlot, pin: PINPolicy = .once, touch: TouchPolicy = .never) throws -> KeyBinding {
        let key = SSHWire.field(Data("ssh-ed25519".utf8)) + SSHWire.field(Data(repeating: slot.rawValue, count: 32))
        return try XCTUnwrap(KeyBinding(slot: slot, key: key, pin: pin, touch: touch))
    }

    private func makeKeyPair() throws -> (SecKey, Data) {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256]
        let key = try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(key))
        let wireKey = try XCTUnwrap(SecKeyCopyExternalRepresentation(publicKey, nil))
        return (key, wireKey as Data)
    }

    @MainActor func testConnectionShowsScopeAndExpandsEachFingerprintWithoutLosingInput() throws {
        let app = NSApplication.shared
        let git = try binding(.cardAuth), login = try binding(.authentication)
        let request = UserInteraction(.authorize([.git, .login]), sealingKey: try makeKeyPair().1)
        let status = ServiceStatus("ready", message: "", serial: 12347446,
                                   bindings: KeyBindings(git: git, login: login), interaction: request)
        let controller = try PINPanel(status) { _ in XCTFail("Inspecting a key must not answer the prompt") }
        defer { controller.dismissPanel() }
        controller.show()
        let panel = try XCTUnwrap(app.windows.first { $0.title == "授权本次连接" && $0.isVisible })
        let content = try XCTUnwrap(panel.contentView)
        func labels() -> [NSTextField] {
            content.layoutSubtreeIfNeeded()
            return descendants(content).compactMap { $0 as? NSTextField }.filter { !$0.isHiddenOrHasHiddenAncestor }
        }
        let visible = labels().map(\.stringValue)
        for value in ["YubiKey 12347446", "Git 签名", "槽位 9E", "SSH 登录", "槽位 9A", "PIV PIN", "6–8 字节"] {
            XCTAssertTrue(visible.contains(value), value)
        }
        XCTAssertFalse(visible.contains { $0.hasPrefix("SHA256:") })
        let buttons = descendants(content).compactMap { $0 as? NSButton }
        XCTAssertEqual(buttons.first { $0.title == "验证并授权" }?.keyEquivalent, "\r")
        XCTAssertEqual(buttons.first { $0.title == "取消" }?.keyEquivalent, "\u{1b}")
        let first = try XCTUnwrap(buttons.first { $0.accessibilityLabel() == "Git 签名 槽位 9E 公钥指纹" })
        let second = try XCTUnwrap(buttons.first { $0.accessibilityLabel() == "SSH 登录 槽位 9A 公钥指纹" })
        let field = try XCTUnwrap(labels().compactMap { $0 as? NSSecureTextField }.first)
        let sample = String(UUID().uuidString.prefix(6))
        field.stringValue = sample
        let initial = panel.frame
        first.performClick(nil)
        let fingerprint = try XCTUnwrap(labels().first { $0.stringValue == git.fingerprint })
        XCTAssertTrue(fingerprint.isSelectable)
        XCTAssertFalse(fingerprint.isEditable)
        XCTAssertFalse(labels().contains { $0.stringValue == login.fingerprint })
        XCTAssertGreaterThan(panel.frame.height, initial.height)
        let oneKeyHeight = panel.frame.height
        second.performClick(nil)
        XCTAssertGreaterThan(panel.frame.height, oneKeyHeight)
        XCTAssertEqual(panel.frame.width, initial.width)
        XCTAssertEqual(panel.frame.maxY, initial.maxY)
        XCTAssertTrue(labels().contains { $0.stringValue == login.fingerprint })
        XCTAssertIdentical(panel.firstResponder, try XCTUnwrap(field.currentEditor()))
        fingerprint.selectText(nil)
        XCTAssertEqual(fingerprint.currentEditor()?.string, git.fingerprint)
        first.performClick(nil)
        XCTAssertFalse(labels().contains { $0.stringValue == git.fingerprint })
        XCTAssertTrue(labels().contains { $0.stringValue == login.fingerprint })
        XCTAssertIdentical(panel.firstResponder, try XCTUnwrap(field.currentEditor()))
        second.performClick(nil)
        XCTAssertEqual(panel.frame, initial)
        XCTAssertEqual(field.stringValue, sample)
        XCTAssertIdentical(panel.firstResponder, try XCTUnwrap(field.currentEditor()))
    }

    @MainActor func testSinglePurposeGrantUsesOnlyTheRequestedBinding() throws {
        let app = NSApplication.shared
        let request = UserInteraction(.authorize([.login]), sealingKey: try makeKeyPair().1)
        let bindings = KeyBindings(git: try binding(.signature, pin: .always), login: try binding(.authentication))
        let status = ServiceStatus("ready", message: "", serial: 12347446, bindings: bindings, interaction: request)
        let controller = try PINPanel(status) { _ in }
        defer { controller.dismissPanel() }
        controller.show()
        let panel = try XCTUnwrap(app.windows.first { $0.title == "授权本次连接" && $0.isVisible })
        let views = descendants(try XCTUnwrap(panel.contentView))
        let titles = views.compactMap { ($0 as? NSTextField)?.stringValue }
        XCTAssertTrue(titles.contains("SSH 登录"))
        XCTAssertFalse(titles.contains("Git 签名"))
        XCTAssertThrowsError(try PINPanel(ServiceStatus("ready", message: "", serial: 12347446,
                                                       interaction: request)) { _ in })
    }

    @MainActor func testHostScopePromptShowsWhichAccessIsBeingSaved() throws {
        let app = NSApplication.shared
        let bindings = KeyBindings(login: try binding(.authentication, pin: .always))
        for scope in [LoginHostScope.listed, .all] {
            let request = UserInteraction(.saveLoginHosts(scope), sealingKey: try makeKeyPair().1)
            let status = ServiceStatus("ready", message: "", serial: 12347446, bindings: bindings, interaction: request)
            let decoded = try JSONDecoder().decode(ServiceStatus.self, from: JSONEncoder().encode(status))
            XCTAssertEqual(decoded.interaction?.targets, [.login])
            let controller = try PINPanel(decoded) { _ in XCTFail("Inspecting the scope must not submit a PIN") }
            defer { controller.dismissPanel() }
            controller.show()
            let panel = try XCTUnwrap(app.windows.first { $0.title == "输入 PIV PIN" && $0.isVisible })
            let labels = descendants(try XCTUnwrap(panel.contentView)).compactMap { $0 as? NSTextField }
            let title = scope == .all ? "保存 SSH 范围 · 全部主机" : "保存 SSH 白名单"
            let label = try XCTUnwrap(labels.first { $0.stringValue == title })
            XCTAssertFalse(label.isHiddenOrHasHiddenAncestor)
            XCTAssertGreaterThanOrEqual(label.bounds.width, label.intrinsicContentSize.width)
        }
    }

    @MainActor func testPromptTakesKeyboardFocusAndClearsInputOnSubmit() throws {
        let app = NSApplication.shared
        let (key, wireKey) = try makeKeyPair()
        var submitted: Data?
        let request = UserInteraction(.gitSign, sealingKey: wireKey)
        let status = ServiceStatus("ready", message: "", serial: 12347446,
                                   bindings: KeyBindings(git: try binding(.signature, pin: .always)), interaction: request)
        let controller = try PINPanel(status) {
            submitted = $0
            XCTAssertFalse(app.windows.contains { $0.title == "输入 PIV PIN" && $0.isVisible })
        }
        controller.show()
        let panel = try XCTUnwrap(app.windows.first { $0.title == "输入 PIV PIN" && $0.isVisible })
        let views = descendants(try XCTUnwrap(panel.contentView))
        let field = try XCTUnwrap(views.compactMap { $0 as? NSSecureTextField }.first)
        let button = try XCTUnwrap(views.compactMap { $0 as? NSButton }.first { $0.title == "验证" })
        XCTAssertTrue(panel.isVisible)
        XCTAssertTrue(panel.isKeyWindow)
        XCTAssertIdentical(panel.firstResponder, try XCTUnwrap(field.currentEditor()))
        let sample = String(UUID().uuidString.prefix(8))
        field.stringValue = sample
        withExtendedLifetime(controller) { button.performClick(nil) }
        XCTAssertEqual(field.stringValue, "")
        let frame = try JSONEncoder().encode(Control(.providePIN, token: "test", sealedPIN: try XCTUnwrap(submitted),
                                                     requestID: request.id))
        XCTAssertNil(frame.range(of: Data(sample.utf8)))
        let decoded = try JSONDecoder().decode(Control.self, from: frame)
        XCTAssertEqual(decoded.requestID, request.id)
        let sealed = try XCTUnwrap(decoded.sealedPIN)
        let decrypted = try XCTUnwrap(SecKeyCreateDecryptedData(key, PINEnvelope.algorithm, sealed as CFData, nil))
        XCTAssertEqual(decrypted as Data, Data(sample.utf8))
        let publicKey = try PINEnvelope.publicKey(wireKey)
        XCTAssertThrowsError(try PINEnvelope.seal("short", to: publicKey))
    }

    @MainActor func testInputPINBringsBackOnlyTheCurrentSharedPanelAndPreservesItsContents() throws {
        let app = NSApplication.shared
        let model = SigningModel()
        let (_, key) = try makeKeyPair()
        let binding = try binding(.signature)
        let prompt = UserInteraction(.authorize([.git, .login]), sealingKey: key)
        func emit(_ request: UserInteraction?, unlocked: Bool = true) throws {
            let status = ServiceStatus("ready", token: "A", message: "已连接", serial: 12347446, git: .needsPIN, ssh: .needsPIN,
                                       bindings: KeyBindings(git: binding, login: binding),
                                       consoleUnlocked: unlocked, pinAuthorization: request == nil ? .idle : .authorizing,
                                       interaction: request)
            model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
        }
        func windows() -> [NSWindow] { app.windows.filter { $0.title == "授权本次连接" && $0.isVisible } }
        try emit(nil)
        let action = try XCTUnwrap(model.status.deviceAction)
        XCTAssertEqual(action, .enterPIN)
        try emit(prompt)
        let panel = try XCTUnwrap(windows().first)
        defer { panel.close() }
        let views = descendants(try XCTUnwrap(panel.contentView))
        let field = try XCTUnwrap(views.compactMap { $0 as? NSSecureTextField }.first)
        let sample = String(UUID().uuidString.prefix(6))
        field.stringValue = sample
        panel.orderOut(nil)
        XCTAssertTrue(windows().isEmpty)
        XCTAssertEqual(action, model.status.deviceAction)
        XCTAssertTrue(model.status.canPerformDeviceAction)
        model.performDeviceAction(action, token: "A")
        XCTAssertEqual(windows().count, 1)
        XCTAssertIdentical(windows().first, panel)
        XCTAssertTrue(panel.isKeyWindow)
        XCTAssertEqual(field.stringValue, sample)
        panel.close()
        model.performDeviceAction(action, token: "A")
        XCTAssertTrue(windows().isEmpty)
        XCTAssertEqual(field.stringValue, "")
        try emit(nil)
        XCTAssertTrue(model.status.canPerformDeviceAction)
        try emit(nil, unlocked: false)
        XCTAssertFalse(model.status.canPerformDeviceAction)
    }

    @MainActor func testTouchPanelHasNoInputAndOnlyUserDismissalCancels() throws {
        let app = NSApplication.shared
        for action in ["button", "close", "superseded"] {
            var cancellations = 0
            let remote = "\(action)@" + String(repeating: "long-host-name.", count: 6) + "example.org"
            let request = UserInteraction(.sshLogin(remote))
            let status = ServiceStatus("ready", message: "", serial: 12347446,
                                       bindings: KeyBindings(login: try binding(.authentication, touch: .always)),
                                       interaction: request)
            let controller = try PINPanel(status) { result in
                XCTAssertNil(result)
                cancellations += 1
            }
            controller.show()
            let panel = try XCTUnwrap(app.windows.first { $0.title == "请触摸 YubiKey" && $0.isVisible })
            let views = descendants(try XCTUnwrap(panel.contentView))
            XCTAssertTrue(views.compactMap { $0 as? NSSecureTextField }.isEmpty)
            let destination = try XCTUnwrap(views.compactMap { $0 as? NSTextField }.first { $0.stringValue == remote })
            XCTAssertFalse(destination.isHiddenOrHasHiddenAncestor)
            XCTAssertGreaterThan(destination.frame.height, 2 * (destination.font?.pointSize ?? 13))
            XCTAssertTrue(panel.isVisible)
            switch action {
            case "button":
                let cancel = try XCTUnwrap(views.compactMap { $0 as? NSButton }.first { $0.title == "取消" })
                cancel.performClick(nil)
            case "close": panel.close()
            default: controller.dismissPanel()
            }
            controller.dismissPanel()
            XCTAssertEqual(cancellations, action == "superseded" ? 0 : 1)
            XCTAssertFalse(panel.isVisible)
        }
    }

    @MainActor func testServiceStatusDoesNotReshowAcknowledgedPromptOrPromptOnLock() throws {
        let app = NSApplication.shared
        let model = SigningModel()
        func emit(_ request: UserInteraction, unlocked: Bool = true) throws {
            let status = ServiceStatus("ready", token: "A", message: "已连接", serial: 12347446,
                                       bindings: KeyBindings(login: try binding(.authentication, touch: .always)),
                                       consoleUnlocked: unlocked, interaction: request)
            model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
        }
        let first = UserInteraction(.sshLogin("one@example.org"))
        let second = UserInteraction(.sshLogin("two@example.org"))
        try emit(first)
        try XCTUnwrap(app.windows.first { $0.title == "请触摸 YubiKey" && $0.isVisible }).close()
        try emit(first)
        XCTAssertFalse(app.windows.contains { $0.title == "请触摸 YubiKey" && $0.isVisible })
        try emit(second)
        XCTAssertTrue(app.windows.contains { $0.title == "请触摸 YubiKey" && $0.isVisible })
        try emit(second, unlocked: false)
        XCTAssertFalse(app.windows.contains { $0.title == "请触摸 YubiKey" && $0.isVisible })
    }
}
