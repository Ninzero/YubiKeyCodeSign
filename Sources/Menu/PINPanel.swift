import SigningShared
import AppKit

private enum PanelLayout {
    static let contentWidth: CGFloat = 400
    static let border: CGFloat = 1
    static let rowInset: CGFloat = 12
    static let textWidth = contentWidth - 2 * (border + rowInset)
}

@MainActor
final class PINPanel: NSObject, NSWindowDelegate {
    let id: UUID
    // A freshly launched menu bar app may be denied activation. Let the panel take key focus itself.
    private let panel = NSPanel(contentRect: .zero,
                                styleMask: [.titled, .closable, .nonactivatingPanel], backing: .buffered, defer: false)
    private let field: NSSecureTextField?
    private let sealingKey: SecKey?
    private var answer: ((Data?) -> Void)?

    init(_ status: ServiceStatus, answer: @escaping (Data?) -> Void) throws {
        guard let interaction = status.interaction, let serial = status.serial else {
            throw ServiceError("缺少授权设备信息。")
        }
        id = interaction.id
        sealingKey = try interaction.sealingKey.map(PINEnvelope.publicKey)
        field = sealingKey == nil ? nil : NSSecureTextField()
        self.answer = answer
        super.init()

        let shared = interaction.purpose == nil
        let note: String
        if shared {
            guard field != nil, !interaction.targets.isEmpty,
                  interaction.targets.allSatisfy({ status.bindings[$0]?.pin == .once }) else {
                throw ServiceError("本次连接的授权范围无效。")
            }
            panel.title = "授权本次连接"
            note = "PIN 会加密缓存，拔出钥匙后清除。"
        } else if field != nil {
            panel.title = "输入 PIV PIN"
            note = "PIN 仅用于本次操作，不会缓存。"
        } else {
            panel.title = "请触摸 YubiKey"
            note = "触摸钥匙以确认下方操作。"
        }
        panel.level = .floating
        panel.hidesOnDeactivate = false
        panel.worksWhenModal = true
        panel.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary, .canJoinAllApplications]
        panel.isReleasedWhenClosed = false
        panel.delegate = self

        let device = Self.deviceHeader(serial: serial, note: note)
        let keys = try Self.keyList(interaction, bindings: status.bindings)
        let stack = column([device, keys], spacing: 16)
        stack.setCustomSpacing(14, after: device)

        let cancelButton = NSButton(title: "取消", target: self, action: #selector(cancel))
        cancelButton.keyEquivalent = "\u{1b}"
        let buttons = NSStackView(views: [NSView(), cancelButton])
        if let field {
            let label = NSTextField(labelWithString: "PIV PIN")
            label.font = .systemFont(ofSize: 13, weight: .medium)
            let length = secondaryLabel("6–8 字节")
            field.setAccessibilityLabel(label.stringValue)
            field.setAccessibilityHelp(length.stringValue)
            field.heightAnchor.constraint(greaterThanOrEqualToConstant: 25).isActive = true
            let heading = NSStackView(views: [label, NSView(), length])
            heading.alignment = .firstBaseline
            stack.addArrangedSubview(column([heading, field], spacing: 7))
            let submit = NSButton(title: shared ? "验证并授权" : "验证", target: self, action: #selector(confirm))
            submit.keyEquivalent = "\r"
            buttons.addArrangedSubview(submit)
        }
        stack.addArrangedSubview(buttons)
        let container = NSView()
        container.addSubview(stack)
        panel.contentView = container
        NSLayoutConstraint.activate([
            stack.widthAnchor.constraint(equalToConstant: PanelLayout.contentWidth),
            keys.widthAnchor.constraint(equalTo: stack.widthAnchor),
            stack.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -20),
            stack.topAnchor.constraint(equalTo: container.topAnchor, constant: 18),
            stack.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -18)
        ])
        panel.setContentSize(container.fittingSize)
        panel.initialFirstResponder = field
    }

    private static func deviceHeader(serial: UInt, note: String) -> NSView {
        let icon = NSImageView(image: NSApp.applicationIconImage)
        icon.setAccessibilityElement(false)
        icon.imageScaling = .scaleProportionallyUpOrDown
        icon.widthAnchor.constraint(equalToConstant: 44).isActive = true
        icon.heightAnchor.constraint(equalToConstant: 44).isActive = true
        let name = NSTextField(labelWithString: "YubiKey \(serial)")
        name.font = .systemFont(ofSize: 15, weight: .semibold)
        let text = column([name, secondaryLabel(note)], spacing: 2)
        text.alignment = .leading
        return NSStackView(views: [icon, text, NSView()])
    }

    private static func keyList(_ interaction: UserInteraction, bindings: KeyBindings) throws -> NSView {
        let list = column([], spacing: 0)
        for purpose in interaction.targets {
            guard let binding = bindings[purpose] else { throw ServiceError("未找到授权密钥。") }
            if !list.arrangedSubviews.isEmpty {
                let separator = NSBox()
                separator.boxType = .separator
                list.addArrangedSubview(separator)
            }
            let row = KeyRow(purpose: purpose, binding: binding, operation: interaction.operation)
            list.addArrangedSubview(row)
            row.widthAnchor.constraint(equalTo: list.widthAnchor).isActive = true
        }
        let box = NSBox()
        box.boxType = .custom
        box.titlePosition = .noTitle
        box.cornerRadius = 8
        box.borderWidth = PanelLayout.border
        box.borderColor = .separatorColor
        box.fillColor = .controlBackgroundColor
        box.contentViewMargins = .zero
        if let content = box.contentView {
            content.addSubview(list)
            NSLayoutConstraint.activate([
                list.leadingAnchor.constraint(equalTo: content.leadingAnchor),
                list.trailingAnchor.constraint(equalTo: content.trailingAnchor),
                list.topAnchor.constraint(equalTo: content.topAnchor),
                list.bottomAnchor.constraint(equalTo: content.bottomAnchor)
            ])
        }
        return box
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

@MainActor
private func column(_ views: [NSView], spacing: CGFloat) -> NSStackView {
    let stack = NSStackView(views: views)
    stack.orientation = .vertical
    stack.alignment = .width
    stack.spacing = spacing
    return stack
}

@MainActor
private func secondaryLabel(_ text: String) -> NSTextField {
    let label = NSTextField(labelWithString: text)
    label.font = .systemFont(ofSize: 12)
    label.textColor = .secondaryLabelColor
    return label
}

@MainActor
private final class KeyRow: NSStackView {
    private let disclosure = NSButton(title: "公钥指纹", target: nil, action: nil)
    private let fingerprint: NSTextField
    private let details: NSStackView

    init(purpose: KeyPurpose, binding: KeyBinding, operation: UserInteraction.Operation) {
        fingerprint = Self.wrappingLabel(binding.fingerprint)
        fingerprint.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        fingerprint.isSelectable = true
        details = column([fingerprint, secondaryLabel("\(binding.algorithm.title) · \(binding.policy)")], spacing: 3)
        details.alignment = .leading
        super.init(frame: .zero)
        orientation = .vertical
        alignment = .leading
        edgeInsets = NSEdgeInsets(top: 8, left: PanelLayout.rowInset, bottom: 8, right: PanelLayout.rowInset)
        spacing = 6

        let title = switch operation {
        case .saveLoginHosts(.all): "保存 SSH 范围 · 全部主机"
        case .saveLoginHosts(.listed): "保存 SSH 白名单"
        default: purpose.title
        }
        let name = NSTextField(labelWithString: title)
        name.font = .systemFont(ofSize: 13, weight: .medium)
        name.widthAnchor.constraint(greaterThanOrEqualToConstant: 68).isActive = true
        let slot = secondaryLabel("槽位 \(binding.slot.name)")
        let labels = NSStackView(views: [name, slot, NSView()])
        labels.addGestureRecognizer(NSClickGestureRecognizer(target: self, action: #selector(toggleDetails)))
        disclosure.target = self
        disclosure.action = #selector(toggleDetails)
        disclosure.isBordered = false
        disclosure.font = slot.font
        disclosure.contentTintColor = .secondaryLabelColor
        disclosure.imagePosition = .imageTrailing
        disclosure.setAccessibilityLabel("\(title) \(slot.stringValue) 公钥指纹")
        let header = NSStackView(views: [labels, disclosure])
        header.distribution = .fill
        addArrangedSubview(header)
        header.widthAnchor.constraint(equalTo: widthAnchor, constant: -2 * PanelLayout.rowInset).isActive = true
        // A long SSH destination must be readable without opening the key details.
        if case .sshLogin(let remote) = operation {
            addArrangedSubview(Self.wrappingLabel(remote))
        }
        addArrangedSubview(details)
        details.isHidden = true
        updateDisclosure()
    }

    required init?(coder: NSCoder) { nil }

    private static func wrappingLabel(_ text: String) -> NSTextField {
        let label = NSTextField(wrappingLabelWithString: text)
        label.lineBreakMode = .byCharWrapping
        label.preferredMaxLayoutWidth = PanelLayout.textWidth
        return label
    }

    private func updateDisclosure() {
        let symbol = details.isHidden ? "chevron.down" : "chevron.up"
        disclosure.image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil)?
            .withSymbolConfiguration(.init(pointSize: 10, weight: .medium))
        disclosure.setAccessibilityExpanded(!details.isHidden)
    }

    @objc private func toggleDetails() {
        // Selecting a fingerprint for copying borrows the panel's field editor.
        if fingerprint.currentEditor() != nil, let field = window?.initialFirstResponder as? NSSecureTextField {
            window?.makeFirstResponder(field)
            field.currentEditor()?.moveToEndOfDocument(nil)
        }
        details.isHidden.toggle()
        updateDisclosure()
        if let window, let content = window.contentView {
            window.setContentSize(content.fittingSize)
        }
    }
}
