import AppKit

@MainActor
extension NSMenuItem {
    func setSymbol(_ name: String) {
        image = NSImage(systemSymbolName: name, accessibilityDescription: nil)
        #if canImport(AppKit, _version: 2700)
        if #available(macOS 27, *) { preferredImageVisibility = .visible }
        #endif
    }

    func setStatus(_ title: String, _ detail: String, symbol: String, attention: Bool) {
        let content = StatusMenuRow.Content(title: title, detail: detail, symbol: symbol,
                                            attention: attention, hasSubmenu: hasSubmenu)
        let current = view as? StatusMenuRow
        guard current?.content != content || current?.needsMeasurement == true else { return }
        setAccessibilityLabel("\(title) \(detail)")
        // Replacing a view during tracking can displace AppKit's highlight.
        // Update the text now and fit long messages the next time the menu opens.
        if let current, current.window != nil {
            current.update(content)
            return
        }
        self.title = title
        let row = StatusMenuRow(content)
        row.setHighlighted(isHighlighted)
        view = row
    }
}

@MainActor
final class StatusMenuRow: NSView {
    struct Content: Equatable {
        let title: String
        let detail: String
        let symbol: String
        let attention: Bool
        let hasSubmenu: Bool
    }

    // Match the regular rows alongside these views in both compact and tall system menus.
    private static let rowHeight: CGFloat = {
        let menu = NSMenu()
        menu.addItem(withTitle: "A", action: nil, keyEquivalent: "")
        let height = menu.size.height
        menu.addItem(withTitle: "B", action: nil, keyEquivalent: "")
        return menu.size.height - height
    }()
    private static let tall = rowHeight >= 24
    private static let titleX: CGFloat = tall ? 36 : 38
    private static let font = NSFont.menuFont(ofSize: 0)
    private static let warning = NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(srgbRed: 1, green: 0.74, blue: 0.49, alpha: 1)
            : NSColor(srgbRed: 0.55, green: 0.23, blue: 0, alpha: 1)
    }

    private(set) var content: Content
    private(set) var needsMeasurement = false
    private let icon = NSImageView()
    private let title: NSTextField
    private let detail: NSTextField
    private let arrow = NSImageView()
    private let trailing: CGFloat
    private var highlighted = false

    init(_ content: Content) {
        self.content = content
        title = NSTextField(labelWithString: content.title)
        detail = NSTextField(wrappingLabelWithString: content.detail)
        title.font = Self.font
        detail.font = Self.font
        detail.alignment = .right
        detail.isSelectable = false
        detail.lineBreakMode = .byWordWrapping
        let edge: CGFloat = Self.tall ? 18 : 13
        trailing = content.hasSubmenu ? edge + 8 + 10 : edge
        let leading = Self.titleX + ceil(title.intrinsicContentSize.width) + 14
        let width = min(440, max(297, leading + ceil(detail.intrinsicContentSize.width) + trailing))
        detail.preferredMaxLayoutWidth = width - leading - trailing
        let height = max(Self.rowHeight, ceil(detail.intrinsicContentSize.height) + 6)
        super.init(frame: NSRect(x: 0, y: 0, width: width, height: height))
        autoresizingMask = [.width]
        icon.image = NSImage(systemSymbolName: content.symbol, accessibilityDescription: nil)
        icon.symbolConfiguration = .init(pointSize: Self.tall ? 11 : 13, weight: .regular)
        addSubview(icon)
        addSubview(title)
        addSubview(detail)
        if content.hasSubmenu {
            arrow.image = NSImage(systemSymbolName: "chevron.right", accessibilityDescription: nil)
            arrow.symbolConfiguration = .init(pointSize: 10, weight: .heavy)
            addSubview(arrow)
        }
        // The menu item announces the title and value together.
        for subview in subviews { subview.setAccessibilityElement(false) }
    }

    required init?(coder: NSCoder) { nil }

    // AppKit owns the entire hit target, including submenu tracking and keyboard navigation.
    override func hitTest(_ point: NSPoint) -> NSView? { nil }

    func update(_ content: Content) {
        guard self.content != content else { return }
        self.content = content
        title.stringValue = content.title
        detail.stringValue = content.detail
        detail.maximumNumberOfLines = 1
        detail.lineBreakMode = .byTruncatingTail
        detail.toolTip = content.detail
        icon.image = NSImage(systemSymbolName: content.symbol, accessibilityDescription: nil)
        setHighlighted(highlighted)
        needsLayout = true
        needsMeasurement = true
    }

    override func layout() {
        super.layout()
        let titleSize = title.intrinsicContentSize
        title.frame = NSRect(x: Self.titleX - 2, y: floor(bounds.midY - titleSize.height / 2),
                             width: titleSize.width, height: titleSize.height)
        icon.frame = NSRect(x: Self.tall ? 12 : 13, y: bounds.midY - 10, width: 20, height: 20)
        let x = title.frame.maxX + 16
        let height = detail.intrinsicContentSize.height
        detail.frame = NSRect(x: x, y: floor(bounds.midY - height / 2),
                              width: bounds.width - trailing - x + 2, height: height)
        arrow.frame = NSRect(x: bounds.width - trailing + 7, y: bounds.midY - 7, width: 10, height: 14)
    }

    override func draw(_ dirtyRect: NSRect) {
        guard highlighted else { return }
        NSColor.controlAccentColor.setFill()
        let radius: CGFloat = Self.tall ? 7 : 4
        NSBezierPath(roundedRect: bounds.insetBy(dx: 5, dy: 0), xRadius: radius, yRadius: radius).fill()
    }

    func setHighlighted(_ highlighted: Bool) {
        self.highlighted = highlighted
        let normal: NSColor = content.hasSubmenu ? .labelColor : .disabledControlTextColor
        let foreground: NSColor = highlighted ? .selectedMenuItemTextColor : normal
        icon.contentTintColor = foreground
        title.textColor = foreground
        arrow.contentTintColor = foreground
        let detailColor: NSColor = content.hasSubmenu ? .secondaryLabelColor : normal
        detail.textColor = highlighted ? foreground : (content.attention ? Self.warning : detailColor)
        needsDisplay = true
    }
}
