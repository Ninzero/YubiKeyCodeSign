import SigningShared
import AppKit

@MainActor
final class PINPanel: NSObject, NSWindowDelegate {
    let id: UUID
    // A freshly launched menu bar app may be denied activation. Let the panel take key focus itself.
    private let panel = NSPanel(contentRect: .zero,
                                styleMask: [.titled, .closable, .nonactivatingPanel], backing: .buffered, defer: false)
    private let field: NSSecureTextField?
    private let sealingKey: SecKey?
    private var answer: ((Data?) -> Void)?

    init(_ interaction: UserInteraction, answer: @escaping (Data?) -> Void) throws {
        id = interaction.id
        sealingKey = try interaction.sealingKey.map(PINEnvelope.publicKey)
        field = sealingKey == nil ? nil : NSSecureTextField()
        self.answer = answer
        super.init()
        panel.title = field == nil ? "请触摸 YubiKey" : "输入 PIV PIN"
        panel.level = .floating
        panel.hidesOnDeactivate = false
        panel.worksWhenModal = true
        panel.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary, .canJoinAllApplications]
        panel.isReleasedWhenClosed = false
        panel.delegate = self
        // Long user@host values would be truncated in a window title.
        let label = NSTextField(wrappingLabelWithString: interaction.title + "\n" + interaction.detail)
        label.preferredMaxLayoutWidth = 400
        label.lineBreakMode = .byCharWrapping
        label.font = .preferredFont(forTextStyle: .body)
        let cancelButton = NSButton(title: "取消", target: self, action: #selector(cancel))
        cancelButton.keyEquivalent = "\u{1b}"
        let buttons = NSStackView(views: [NSView(), cancelButton])
        let stack = NSStackView(views: [label])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 13
        stack.translatesAutoresizingMaskIntoConstraints = false
        if let field {
            field.placeholderString = "PIV PIN（6–8 字节）"
            field.setAccessibilityLabel("PIV PIN")
            stack.addArrangedSubview(field)
            field.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
            let submit = NSButton(title: "验证", target: self, action: #selector(confirm))
            submit.keyEquivalent = "\r"
            buttons.addArrangedSubview(submit)
        }
        stack.addArrangedSubview(buttons)
        let container = NSView()
        container.addSubview(stack)
        panel.contentView = container
        NSLayoutConstraint.activate([
            stack.widthAnchor.constraint(equalToConstant: 400),
            stack.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -20),
            stack.topAnchor.constraint(equalTo: container.topAnchor, constant: 20),
            stack.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -20),
            label.widthAnchor.constraint(equalTo: stack.widthAnchor),
            buttons.widthAnchor.constraint(equalTo: stack.widthAnchor)
        ])
        panel.setContentSize(container.fittingSize)
        panel.initialFirstResponder = field
    }

    func show() {
        // The model retains a submitted or cancelled panel until the service acknowledges it.
        guard answer != nil else { return }
        if !panel.isVisible { panel.center() }
        if let field {
            panel.makeKeyAndOrderFront(nil)
            if field.currentEditor() == nil { panel.makeFirstResponder(field) }
        } else {
            panel.orderFrontRegardless()
        }
    }

    private func clearInput() {
        field?.currentEditor()?.string = ""
        field?.stringValue = ""
    }

    // A service-initiated close must not send a cancellation for a superseded request.
    func dismissPanel() {
        answer = nil
        clearInput()
        panel.orderOut(nil)
        panel.close()
    }

    @objc private func cancel() { panel.close() }

    @objc private func confirm() {
        guard let answer, let field, let sealingKey,
              let ciphertext = try? autoreleasepool(invoking: { try PINEnvelope.seal(field.stringValue, to: sealingKey) })
        else { NSSound.beep(); field?.selectText(nil); return }
        dismissPanel()
        answer(ciphertext)
    }

    func windowWillClose(_ notification: Notification) {
        clearInput()
        let callback = answer
        answer = nil
        callback?(nil)
    }
}
