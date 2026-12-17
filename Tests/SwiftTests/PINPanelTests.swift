import AppKit
import SigningShared
import XCTest
@testable import Menu

final class PINPanelTests: XCTestCase {
    @MainActor private func descendants(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(descendants) }

    @MainActor func testPromptTakesKeyboardFocusAndClearsInputOnSubmit() throws {
        let app = NSApplication.shared
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256]
        let key = try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(key))
        let wireKey = try XCTUnwrap(SecKeyCopyExternalRepresentation(publicKey, nil))
        var submitted: Data?
        let request = UserInteraction(purpose: .git, title: "Git 签名授权", detail: "9C · 每次输入 PIN", sealingKey: wireKey as Data)
        let controller = try PINPanel(request) {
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
        XCTAssertThrowsError(try PINEnvelope.seal("short", to: publicKey))
    }

    @MainActor func testTouchPanelHasNoInputAndOnlyUserDismissalCancels() throws {
        let app = NSApplication.shared
        for action in ["button", "close", "superseded"] {
            var cancellations = 0
            let request = UserInteraction(purpose: .login, title: "触摸钥匙 \(action)", detail: "SSH 登录")
            let controller = try PINPanel(request) { result in
                XCTAssertNil(result)
                cancellations += 1
            }
            controller.show()
            let panel = try XCTUnwrap(app.windows.first { $0.title == "请触摸 YubiKey" && $0.isVisible })
            let views = descendants(try XCTUnwrap(panel.contentView))
            XCTAssertTrue(views.compactMap { $0 as? NSSecureTextField }.isEmpty)
            XCTAssertTrue(views.compactMap { $0 as? NSTextField }.contains { $0.stringValue.contains(request.title) })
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
            let status = ServiceStatus("ready", token: "A", message: "已连接", consoleUnlocked: unlocked, interaction: request)
            model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
        }
        let first = UserInteraction(purpose: .login, title: "待触摸 · 1", detail: "A")
        let second = UserInteraction(purpose: .login, title: "待触摸 · 2", detail: "B")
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
