import AppKit
import SigningShared
import SwiftUI

extension KeyBinding {
    var policySummary: String {
        let pinText = switch pin {
        case .once: "每次授权输入一次 PIN"
        case .always: "每次签名输入 PIN"
        case .never: "无需 PIN"
        }
        let touchText = switch touch {
        case .never: "无需触摸"
        case .cached: "按提示触摸（缓存约 15 秒）"
        case .always: "每次触摸"
        }
        return pinText + "，" + touchText
    }
}

extension PanelPageView {
    func hint(_ text: String) -> some View {
        Label(text, systemImage: "info.circle")
            .font(.callout).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, 3)
    }

    func section<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 0, content: content)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor).opacity(0.65))
            .clipShape(RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(.quaternary))
    }

    @ViewBuilder
    func allowlist<Item, ID: Hashable, Row: View>(
        _ items: [Item], id: KeyPath<Item, ID>, noun: String, emptyIcon: String, caption: String,
        @ViewBuilder row: @escaping (Item) -> Row, edit: @escaping () -> Void
    ) -> some View {
        if let notice = allowlistNotice { hint(notice) }
        section {
            if items.isEmpty {
                ViewThatFits(in: .vertical) {
                    VStack(spacing: 8) {
                        Image(systemName: emptyIcon).font(.system(size: 24))
                        Text("尚未添加\(noun)")
                    }
                    Label("尚未添加\(noun)", systemImage: emptyIcon)
                }
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, minHeight: 0, idealHeight: 116, maxHeight: 116)
            } else {
                let rows = LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(items, id: id) { item in
                        if item[keyPath: id] != items.first?[keyPath: id] {
                            Divider().padding(.leading, 41)
                        }
                        HStack(spacing: 9) { row(item) }
                            .lineLimit(1).truncationMode(.middle)
                            .padding(.horizontal, 12).frame(height: 38)
                    }
                }
                if scrollsPage {
                    rows
                } else {
                    ScrollView { rows }
                        .frame(height: surface == .sectionWindow ? nil : min(CGFloat(items.count) * 39 - 1, 216))
                }
            }
        }
        Text(caption)
            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        Button(items.isEmpty ? "添加\(noun)…" : "编辑白名单…", action: edit)
            .buttonStyle(.borderedProminent)
    }

    func rowLabel(_ title: String, icon: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: icon).frame(width: 18).accessibilityHidden(true)
            Text(title)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    func row(_ title: String, icon: String, detail: String? = nil, attention: Bool = false,
             arrow: Bool = true, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack {
                rowLabel(title, icon: icon)
                if let detail {
                    if attention { Image(systemName: "exclamationmark.circle.fill").foregroundStyle(.orange) }
                    Text(detail).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                }
                if arrow { Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary) }
            }
            .padding(.horizontal, 12)
            .frame(height: 38)
        }
        .buttonStyle(PanelRowStyle())
        .modifier(RowFocus(navigates: arrow))
    }
}

struct RowFocus: ViewModifier {
    let navigates: Bool
    @FocusState private var focused: Bool

    func body(content: Content) -> some View {
        content
            .focused($focused)
            .background(Color.accentColor.opacity(focused ? 0.14 : 0))
            .keyboardShortcut(focused && navigates ? .defaultAction : nil)
    }
}

struct PanelRowStyle: ButtonStyle {
    var highlightsOnHover = true
    typealias Hover = State<Bool>
    @Hover private var hovering = false
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .contentShape(Rectangle())
            .background(Color.primary.opacity(!enabled ? 0 : configuration.isPressed ? 0.13 : hovering ? 0.07 : 0))
            .opacity(enabled ? 1 : 0.5)
            .onHover { hovering = highlightsOnHover && $0 }
    }
}

struct SetupRow: View {
    let number: Int?
    let title: String
    let detail: String
    let symbol: String

    var body: some View {
        HStack(spacing: 10) {
            if let number {
                Text(String(number)).font(.caption.weight(.medium))
                    .frame(width: 18, height: 18).background(.quaternary, in: Circle())
            }
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                Text(detail).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Image(systemName: symbol).font(.callout).foregroundStyle(.secondary)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
    }
}

struct PanelCopyButton: View {
    let title: String
    let value: String?
    var step: Int?
    var detail: String = ""

    var body: some View {
        if !detail.isEmpty {
            ClipboardButton(value: value) { copied in
                SetupRow(number: step, title: copied ? "已复制" : title,
                         detail: detail, symbol: copied ? "checkmark" : "doc.on.doc")
            }
            .buttonStyle(PanelRowStyle())
        } else {
            ClipboardButton(value: value) { copied in Text(copied ? "已复制指纹" : title) }
        }
    }
}

struct ClipboardButton<Content: View>: View {
    let value: String?
    let label: (Bool) -> Content
    typealias Feedback = State<Bool>
    @Feedback private var copied = false

    var body: some View {
        Button(action: copy) { label(copied) }
            .disabled(value == nil)
            .task(id: copied) {
                guard copied else { return }
                try? await Task.sleep(for: .seconds(1.5))
                if !Task.isCancelled { copied = false }
            }
    }

    private func copy() {
        guard let value else { return }
        copied = copyToClipboard(value)
    }
}

extension PanelPageView {
    func dismissPopover() {
        if !detached { navigation?.close() }
    }

    func preferenceBinding<Value>(_ path: KeyPath<SigningModel, Value>, set: @escaping (Value) -> Void) -> Binding<Value> {
        let token = status.token
        return Binding {
            model[keyPath: path]
        } set: { value in
            guard model.status.token == token, model.status.consoleUnlocked else { return }
            set(value)
        }
    }

    @ViewBuilder
    func takeoverSwitches(_ purpose: KeyPurpose, enabled: Binding<Bool>, allowLocked: Binding<Bool>) -> some View {
        let action = purpose == .git ? "签名" : "登录"
        section {
            Toggle(isOn: enabled) {
                rowLabel("用 YubiKey 处理 \(purpose.title)", icon: "key")
            }
            .padding(.horizontal, 12).frame(height: 38)
            Divider()
            Toggle(isOn: allowLocked) {
                rowLabel("锁屏时仍允许\(action)", icon: "lock")
            }
            .padding(.horizontal, 12).frame(height: 38)
            .disabled(!enabled.wrappedValue)
        }
        .toggleStyle(.switch)
        .controlSize(.small)
        if enabled.wrappedValue && allowLocked.wrappedValue && model.canEditBindings && status.bindings[purpose]?.pin == .always {
            hint("这把密钥每次都要输入 PIN，锁屏时仍会暂停\(action)。")
        }
    }

    func pauseButton(_ purpose: KeyPurpose, enabled: Bool) -> some View {
        let paused = status[purpose] == .paused
        let operation = status.pauseOperation(for: purpose, enabled: enabled)
        let token = status.token
        return row(paused ? "恢复使用" : "临时暂停", icon: paused ? "play.circle" : "pause.circle", arrow: false) {
            let active = purpose == .git ? model.gitSettings.enabled : model.sshSettings.enabled
            guard let operation, model.status.token == token, model.status.consoleUnlocked,
                  model.status.pauseOperation(for: purpose, enabled: active) == operation else { return }
            model.send(operation, purpose: purpose)
        }
        .disabled(operation == nil)
        .help("只影响本次连接中的\(purpose.title)，保留授权和开关设置")
    }

    func keyRow(_ purpose: KeyPurpose) -> some View {
        let destination: MenuPage = purpose == .git ? .gitKey : .sshKey
        return row(destination.title, icon: "key.horizontal", detail: status.bindings[purpose]?.slot.name) {
            navigation?.push(destination)
        }
    }

    func keyDetails(_ purpose: KeyPurpose, enabled: Bool) -> some View {
        let binding = model.canEditBindings ? status.bindings[purpose] : nil
        let slot = status[purpose]
        return section {
            VStack(alignment: .leading, spacing: 9) {
                HStack {
                    Label(binding.map { "\($0.slot.name) · \($0.algorithm.title)" } ?? "未选择密钥", systemImage: "key")
                        .font(.headline)
                    Spacer()
                    Button(binding == nil ? "选择密钥…" : "管理绑定…") {
                        dismissPopover()
                        model.editBindings()
                    }
                    .buttonStyle(.borderless)
                    .disabled(!model.canEditBindings)
                }
                if let binding {
                    Text(binding.policySummary).foregroundStyle(.secondary).help(binding.policy)
                    HStack {
                        PanelCopyButton(title: "复制公钥指纹", value: binding.fingerprint)
                        Button(slot == .checking ? "正在检查…" : "重新检查密钥") {
                            guard model.status.bindings[purpose] == binding, model.canEditBindings,
                                  model.status[purpose] != .paused else { return }
                            model.send(.refreshKey, purpose: purpose)
                        }
                        .disabled(!enabled || slot == nil || slot == .paused || slot == .checking)
                        .help(purpose == .git ? "重新读取签名密钥" : "重新读取登录密钥")
                    }
                    .controlSize(.small)
                } else {
                    Text(model.canEditBindings ? "请先为\(purpose.title)选择一把密钥。" : "连接已配对的钥匙后可管理密钥。")
                        .foregroundStyle(.secondary)
                }
            }
            .padding(12)
        }
    }
}
