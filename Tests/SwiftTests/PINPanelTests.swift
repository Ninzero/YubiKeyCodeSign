import AppKit
import SigningShared
import XCTest
@testable import Menu

final class PINPanelTests: XCTestCase {
    @MainActor func testPromptTakesKeyboardFocusAndClearsInputOnSubmit() throws {
        let app = NSApplication.shared
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256]
        let key = try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(key))
        let wireKey = try XCTUnwrap(SecKeyCopyExternalRepresentation(publicKey, nil))
        var submitted: Data?
        let controller = PINPanel(token: "test", serial: 0, sealingKey: try PINEnvelope.publicKey(wireKey as Data)) {
            submitted = $0
            XCTAssertFalse(app.windows.contains { $0.title == "解锁 YubiKey PIV" && $0.isVisible })
        }
        func descendants(_ view: NSView) -> [NSView] { [view] + view.subviews.flatMap(descendants) }
        let panel = try XCTUnwrap(app.windows.first { $0.title == "解锁 YubiKey PIV" })
        let views = descendants(try XCTUnwrap(panel.contentView))
        let field = try XCTUnwrap(views.compactMap { $0 as? NSSecureTextField }.first)
        let button = try XCTUnwrap(views.compactMap { $0 as? NSButton }.first { $0.title == "验证" })
        controller.show()
        XCTAssertTrue(panel.isVisible)
        XCTAssertTrue(panel.isKeyWindow)
        XCTAssertIdentical(panel.firstResponder, try XCTUnwrap(field.currentEditor()))
        let sample = String(UUID().uuidString.prefix(8))
        field.stringValue = sample
        withExtendedLifetime(controller) { button.performClick(nil) }
        XCTAssertEqual(field.stringValue, "")
        let frame = try JSONEncoder().encode(Control(.unlock, token: "test", sealedPIN: try XCTUnwrap(submitted)))
        XCTAssertNil(frame.range(of: Data(sample.utf8)))
        let sealed = try XCTUnwrap(JSONDecoder().decode(Control.self, from: frame).sealedPIN)
        let decrypted = try XCTUnwrap(SecKeyCreateDecryptedData(key, PINEnvelope.algorithm, sealed as CFData, nil))
        XCTAssertEqual(decrypted as Data, Data(sample.utf8))
        XCTAssertThrowsError(try PINEnvelope.seal("short", to: publicKey))
    }
}
