import SigningShared
import AppKit

@MainActor
final class PINPanel: NSObject, NSWindowDelegate {
    let token: String
    // A freshly launched menu bar app may be denied activation. Let the panel take key focus itself.
    private let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 370, height: 150),
                                styleMask: [.titled, .closable, .nonactivatingPanel], backing: .buffered, defer: false)
    private let field = NSSecureTextField()
    private let sealingKey: SecKey
    private let submitPIN: (Data) -> Void

    init(token: String, serial: Int, sealingKey: SecKey, sshEnabled: Bool = false, submit: @escaping (Data) -> Void) {
        self.token = token
        self.sealingKey = sealingKey
        self.submitPIN = submit
        super.init()
        panel.title = sshEnabled ? "YubiKey 签名和 SSH 登录授权" : "YubiKey 签名授权"
        panel.level = .floating
        panel.hidesOnDeactivate = false
        panel.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary, .canJoinAllApplications]
        panel.isReleasedWhenClosed = false
        panel.delegate = self
        let label = NSTextField(labelWithString: "为 YubiKey \(serial) 的本次连接输入 PIV PIN")
        label.font = .preferredFont(forTextStyle: .body)
        field.placeholderString = "PIV PIN"
        field.setAccessibilityLabel("PIV PIN")
        let cancel = NSButton(title: "取消", target: self, action: #selector(dismissPanel))
        cancel.keyEquivalent = "\u{1b}"
        let submit = NSButton(title: "验证", target: self, action: #selector(confirm))
        submit.keyEquivalent = "\r"
        let buttons = NSStackView(views: [NSView(), cancel, submit])
        buttons.orientation = .horizontal
        let stack = NSStackView(views: [label, field, buttons])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 13
        stack.translatesAutoresizingMaskIntoConstraints = false
        let container = NSView()
        container.addSubview(stack)
        panel.contentView = container
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -20),
            stack.centerYAnchor.constraint(equalTo: container.centerYAnchor),
            field.widthAnchor.constraint(equalTo: stack.widthAnchor),
            buttons.widthAnchor.constraint(equalTo: stack.widthAnchor)
        ])
        panel.initialFirstResponder = field
    }

    func show() {
        panel.center()
        panel.makeKeyAndOrderFront(nil)
        panel.makeFirstResponder(field)
    }

    private func clearInput() {
        field.currentEditor()?.string = ""
        field.stringValue = ""
    }

    @objc func dismissPanel() {
        clearInput()
        panel.orderOut(nil)
        panel.close()
    }

    @objc private func confirm() {
        guard let ciphertext = try? autoreleasepool(invoking: { try PINEnvelope.seal(field.stringValue, to: sealingKey) })
        else { NSSound.beep(); return }
        dismissPanel()
        submitPIN(ciphertext)
    }

    func windowWillClose(_ notification: Notification) { clearInput() }
}
