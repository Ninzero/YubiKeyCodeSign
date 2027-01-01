import AppKit
import SwiftUI

enum MenuPage: Hashable {
    case home, git, ssh, settings
    case gitKey, sshKey, gitApps, hosts, gitHistory, sshHistory

    var title: String {
        switch self {
        case .home: "YubiKeyCodeSign"
        case .git: "Git 签名"
        case .ssh: "SSH 登录"
        case .settings: "通用设置"
        case .gitKey: "签名密钥"
        case .sshKey: "登录密钥"
        case .gitApps: "指定应用"
        case .hosts: "指定主机"
        case .gitHistory: "Git 签名记录"
        case .sshHistory: "SSH 签名记录"
        }
    }

    var section: MenuPage? {
        switch self {
        case .git, .gitKey, .gitApps, .gitHistory: .git
        case .ssh, .sshKey, .hosts, .sshHistory: .ssh
        case .home, .settings: nil
        }
    }
}

enum MenuSurface {
    case popover, fallbackWindow, sectionWindow

    var initialWidth: CGFloat { self == .popover ? 346 : 420 }
}

/// Navigation is local to each surface. Only the live device model is shared.
@MainActor
final class MenuPanel: NSObject, NSPopoverDelegate, NSWindowDelegate {
    private(set) var popover: NSPopover?
    private(set) var windows: [MenuPage: NSWindow] = [:]
    private var sectionSizes: [MenuPage: NSSize] = [:]
    private var dismissalEvent: TimeInterval?

    func toggle(for model: SigningModel, relativeTo anchor: NSView) {
        guard model.status.consoleUnlocked else { return }
        if let popover { popover.performClose(nil); return }
        // A transient popover can close before the status button receives the same click.
        if let event = NSApp.currentEvent, event.window === anchor.window, event.timestamp == dismissalEvent { return }
        NSApp.activate(ignoringOtherApps: true)
        guard anchor.window != nil, !anchor.bounds.isEmpty else {
            openWindow(for: model, path: [.home])
            return
        }
        let popover = NSPopover()
        popover.behavior = .transient
        popover.delegate = self
        let controller = MenuPageController(model: model, path: [.home], surface: .popover)
        popover.contentViewController = controller
        popover.contentSize = controller.preferredContentSize
        self.popover = popover
        popover.show(relativeTo: anchor.bounds, of: anchor, preferredEdge: .minY)
        if !popover.isShown {
            self.popover = nil
            openWindow(for: model, path: [.home])
        }
    }

    @discardableResult
    func bringForward(_ section: MenuPage) -> Bool {
        guard let window = windows[section] else { return false }
        popover?.close()
        if window.isMiniaturized { window.deminiaturize(nil) }
        window.makeKeyAndOrderFront(nil)
        return true
    }

    func detach(for model: SigningModel, from controller: MenuPageController) {
        guard model.status.consoleUnlocked, let popover, popover.contentViewController === controller,
              let section = controller.page.section, let first = controller.path.firstIndex(of: section) else { return }
        // Back inside the detached window stops at the section it belongs to.
        let path = Array(controller.path[first...])
        popover.close()
        openWindow(for: model, path: path)
    }

    private func openWindow(for model: SigningModel, path: [MenuPage]) {
        guard let root = path.first, !bringForward(root) else { return }
        let surface: MenuSurface = root == .home ? .fallbackWindow : .sectionWindow
        let controller = MenuPageController(model: model, path: path, surface: surface)
        let window = NSWindow(contentViewController: controller)
        window.title = root.title
        if surface == .sectionWindow {
            window.contentMinSize = NSSize(width: 360, height: 220)
            if let size = sectionSizes[root] { window.setContentSize(size) }
        } else {
            window.styleMask.remove(.resizable)
            window.setContentSize(controller.preferredContentSize)
        }
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.center()
        if let other = windows.values.first {
            window.cascadeTopLeft(from: NSPoint(x: other.frame.minX + 24, y: other.frame.maxY - 24))
        }
        windows[root] = window
        window.makeKeyAndOrderFront(nil)
    }

    func closeAll() {
        popover?.close()
        for window in Array(windows.values) { window.close() }
    }

    func popoverWillClose(_ notification: Notification) {
        guard let closing = notification.object as? NSPopover, closing === popover else { return }
        dismissalEvent = NSApp.currentEvent?.timestamp
        (closing.contentViewController as? MenuPageController)?.stop()
        popover = nil
    }

    func windowWillClose(_ notification: Notification) {
        guard let window = notification.object as? NSWindow,
              let root = windows.first(where: { $0.value === window })?.key else { return }
        (window.contentViewController as? MenuPageController)?.stop()
        if root != .home { sectionSizes[root] = window.contentLayoutRect.size }
        windows[root] = nil
    }
}

private final class PageContainer: NSView {
    override var isFlipped: Bool { true }
    var moving = false
    override func hitTest(_ point: NSPoint) -> NSView? {
        moving ? self : super.hitTest(point)
    }
}

@MainActor
final class MenuPageController: NSViewController {
    private let model: SigningModel
    private let surface: MenuSurface
    private let container = PageContainer()
    private var current: NSHostingView<PanelPageView>?
    private var transition: Task<Void, Never>?
    private var keyMonitor: Any?
    private(set) var path: [MenuPage]
    var page: MenuPage { path.last ?? .home }

    init(model: SigningModel, path: [MenuPage], surface: MenuSurface) {
        self.model = model
        self.path = path
        self.surface = surface
        super.init(nibName: nil, bundle: nil)
        container.wantsLayer = true
        container.layer?.masksToBounds = true
        view = container
        displayPage(backwards: false)
    }

    required init?(coder: NSCoder) { nil }

    func push(_ next: MenuPage) {
        guard next != page, next != .home else { return }
        if next.section == next, model.menuPanel.bringForward(next) { return }
        path.append(next)
        if next == .settings { model.refreshLoginStatus() }
        displayPage(backwards: false)
    }

    func back() {
        guard path.count > 1 else { close(); return }
        path.removeLast()
        displayPage(backwards: true)
    }

    func close() {
        if surface == .popover { model.menuPanel.popover?.performClose(nil) }
        else { view.window?.performClose(nil) }
    }

    func detach() { model.menuPanel.detach(for: model, from: self) }

    private func displayPage(backwards: Bool) {
        finishTransition()
        let old = current
        let content = PanelPageView(model: model, page: page, surface: surface, navigation: self)
        let incoming = NSHostingView(rootView: content)
        incoming.sizingOptions = [.intrinsicContentSize]
        current = incoming
        container.addSubview(incoming)
        if surface == .sectionWindow {
            // preferredContentSize would constrain the window back to its initial size.
            if old == nil {
                let height = min(480, max(260, ceil(incoming.fittingSize.height)))
                container.setFrameSize(NSSize(width: surface.initialWidth, height: height))
            }
            incoming.sizingOptions = []
            incoming.autoresizingMask = [.width, .height]
            incoming.frame = container.bounds
        } else {
            incoming.frame = NSRect(x: 0, y: 0, width: surface.initialWidth, height: ceil(incoming.fittingSize.height))
        }
        let height = incoming.frame.height
        guard let old, view.window != nil, !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion else {
            old?.removeFromSuperview()
            resize(height)
            return
        }

        // Move the whole page and animate the popover's bottom edge on the same clock.
        let startHeight = container.frame.height
        let start = ProcessInfo.processInfo.systemUptime
        let fps = max(60, view.window?.screen?.maximumFramesPerSecond ?? 60)
        container.moving = true
        old.setAccessibilityHidden(true)
        incoming.alphaValue = 0
        // The two pages slide at different speeds. Clip the page underneath
        // at the leading edge of the front page so their text never overlaps.
        let (front, behind) = backwards ? (old, incoming) : (incoming, old)
        let mask = CALayer()
        mask.backgroundColor = NSColor.black.cgColor
        behind.layer?.mask = mask
        transition = Task { @MainActor [weak self] in
            while let self, !Task.isCancelled {
                let t = min(1, (ProcessInfo.processInfo.systemUptime - start) / 0.255)
                let progress = CGFloat(1 - pow(1 - t, 3))
                let width = self.container.bounds.width
                old.setFrameOrigin(.init(x: width * (backwards ? 1 : -0.38) * progress, y: 0))
                incoming.setFrameOrigin(.init(x: width * (backwards ? -0.4 : 1) * (1 - progress), y: 0))
                CATransaction.begin()
                CATransaction.setDisableActions(true)
                mask.frame = CGRect(x: 0, y: 0, width: front.frame.minX - behind.frame.minX, height: behind.frame.height)
                CATransaction.commit()
                old.alphaValue = 1 - progress * 0.65
                incoming.alphaValue = 0.35 + 0.65 * progress
                self.resize(startHeight + (height - startHeight) * progress)
                if t >= 1 { self.finishTransition(); break }
                try? await Task.sleep(for: .seconds(1.0 / Double(fps)))
            }
        }
    }

    func updateHeight(_ height: CGFloat, for page: MenuPage) {
        guard surface != .sectionWindow, page == self.page, let current, height > 0 else { return }
        current.setFrameSize(.init(width: surface.initialWidth, height: ceil(height)))
        if !container.moving { resize(height) }
    }

    private func resize(_ height: CGFloat) {
        guard surface != .sectionWindow else { return }
        let size = NSSize(width: surface.initialWidth, height: ceil(height))
        guard preferredContentSize != size else { return }
        preferredContentSize = size
        if let popover = model.menuPanel.popover, popover.contentViewController === self {
            popover.animates = false
            popover.contentSize = size
        } else if surface == .fallbackWindow, let window = view.window {
            var frame = window.frame
            let delta = size.height - container.frame.height
            frame.origin.y -= delta
            frame.size.height += delta
            window.setFrame(frame, display: true)
        } else {
            container.setFrameSize(size)
        }
    }

    private func finishTransition() {
        transition?.cancel()
        transition = nil
        container.moving = false
        for child in container.subviews where child !== current { child.removeFromSuperview() }
        guard let current else { return }
        current.layer?.mask = nil
        current.alphaValue = 1
        current.setFrameOrigin(.zero)
        resize(current.frame.height)
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        guard keyMonitor == nil else { return }
        // Don't preselect a device action (especially revoke) on a mouse open.
        view.window?.makeFirstResponder(nil)
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            guard let self, let window = self.view.window, event.window === window,
                  event.modifierFlags.intersection([.command, .option, .control, .shift]).isEmpty else { return event }
            if self.container.moving, [36, 49, 125, 126].contains(event.keyCode) { return nil }
            switch event.keyCode {
            case 53: self.back()
            case 123 where self.path.count > 1 && !(window.firstResponder is NSTextView): self.back()
            case 125 where !(window.firstResponder is NSTextView): window.selectNextKeyView(nil)
            case 126 where !(window.firstResponder is NSTextView): window.selectPreviousKeyView(nil)
            default: return event
            }
            return nil
        }
    }

    func stop() {
        if transition != nil { finishTransition() }
        if let keyMonitor { NSEvent.removeMonitor(keyMonitor); self.keyMonitor = nil }
    }

    override func viewDidDisappear() {
        super.viewDidDisappear()
        stop()
    }
}
