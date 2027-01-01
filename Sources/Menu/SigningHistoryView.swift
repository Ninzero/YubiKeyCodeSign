import SigningShared
import SwiftUI

extension Date.FormatStyle {
    static func historyTime(locale: Locale, date: DateStyle = .omitted) -> Self {
        let style = Self(date: date, time: .standard, locale: locale)
        switch locale.hourCycle {
        case .zeroToTwentyThree, .oneToTwentyFour: return style.hour(.twoDigits(amPM: .omitted))
        default: return style
        }
    }
}

struct HistoryItem: Hashable {
    struct Fingerprint: Hashable {
        let label: String
        let value: String

        static func signingKey(_ value: String, outcome: SigningOutcome) -> Self {
            Self(label: outcome == .signed ? "签名公钥指纹" : "请求的公钥指纹", value: value)
        }
    }

    let time: Date
    let outcome: SigningOutcome
    let title: String
    let loginTarget: String?
    let status: String?
    let iconLabel: String?
    let reason: String?
    let note: String?
    let fingerprints: [Fingerprint]

    init(git event: SigningEvent) {
        time = event.time
        outcome = event.reason.outcome
        title = event.application ?? event.reason.action
        loginTarget = nil
        // With an app name as the title, only the icon conveys the result.
        iconLabel = event.application == nil ? nil : event.reason.action
        status = nil
        reason = switch event.reason {
        case .signed: nil
        case .hardwareFailed: "YubiKey 签名已取消或未完成"
        case .keyMismatch: "Git 与 YubiKey 的公钥不匹配"
        case .appNotAllowed: "来源应用不在白名单中"
        case .agentUnreachable: "无法连接 YubiKey 签名服务"
        case .unreadableKey: "无法读取 Git 请求的公钥"
        case .unsupportedRequest: "不支持本次签名请求的参数"
        default: event.reason.explanation
        }
        if outcome == .fallback {
            note = "已选择原签名程序，最终签名结果未知。"
        } else if event.reason == .hardwareFailed {
            note = "本次没有转交其他签名程序。"
        } else {
            note = nil
        }
        if let key = event.requested, key == event.active {
            fingerprints = [.signingKey(key, outcome: outcome)]
        } else {
            fingerprints = [
                event.requested.map { Fingerprint(label: "Git 请求的公钥指纹", value: $0) },
                event.active.map { Fingerprint(label: "YubiKey 公钥指纹", value: $0) }
            ].compactMap { $0 }
        }
    }

    init(login event: LoginEvent) {
        time = event.time
        outcome = event.outcome
        if let host = event.hostFingerprint {
            title = "\(event.target) · \(host.prefix(16))…"
            loginTarget = nil
        } else {
            title = event.target.isEmpty ? "全部主机" : event.target
            loginTarget = event.target.isEmpty ? nil : event.target
        }
        iconLabel = nil
        status = switch outcome {
        case .signed: "已签名"
        case .failed: "签名失败"
        case .fallback: "未接管"
        }
        reason = outcome == .fallback ? "预检未通过，沿用原 SSH 配置" : nil
        if outcome == .fallback {
            note = event.target.isEmpty ? "接管全部主机时，预检无法获取主机别名或登录结果。" : "本次预检只记录了主机别名，无法确认后续使用的密钥或登录结果。"
            fingerprints = []
        } else {
            note = nil
            fingerprints = [
                event.hostFingerprint.map { Fingerprint(label: "服务器主机密钥指纹", value: $0) },
                event.fingerprint.map { Fingerprint.signingKey($0, outcome: event.outcome) }
            ].compactMap { $0 }
        }
    }
}

struct GitHistoryView: View {
    private final class History: ObservableObject {
        private let store: SigningHistory
        @Published private(set) var items: [HistoryItem] = []

        init(store: SigningHistory) {
            self.store = store
            refresh()
        }

        func refresh() {
            items = store.recent().reversed().map(HistoryItem.init(git:))
        }
    }

    @StateObject private var history: History
    private let fillsWindow: Bool

    init(store: SigningHistory = .current, fillsWindow: Bool = false) {
        // The panel measures fittingSize before onAppear to set the transition's target height.
        _history = StateObject(wrappedValue: History(store: store))
        self.fillsWindow = fillsWindow
    }

    var body: some View {
        HistoryList(items: history.items, fillsWindow: fillsWindow)
        HStack {
            Text("最多保留 20 条记录").foregroundStyle(.secondary)
            Spacer()
            Button(action: history.refresh) { Label("刷新", systemImage: "arrow.clockwise") }
                .buttonStyle(.borderless)
        }
        .font(.callout)
        .padding(.horizontal, 3)
    }
}

struct HistoryList: View {
    typealias Selection = State<HistoryItem?>
    @Selection private var expanded: HistoryItem?
    @Environment(\.calendar) private var calendar
    let items: [HistoryItem]
    var fillsWindow = false

    var body: some View {
        // Keep the same rows alive when expanding one makes the list scrollable.
        ScrollViewReader { proxy in
            ScrollView { rows }
                .task(id: expanded) {
                    guard let expanded else { return }
                    await Task.yield()
                    if !Task.isCancelled { proxy.scrollTo(expanded, anchor: .center) }
                }
        }
        .frame(maxHeight: fillsWindow ? .infinity : 256)
        .background(Color(nsColor: .controlBackgroundColor).opacity(0.65))
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(.quaternary))
        .task(id: items) {
            if let expanded, !items.contains(expanded) { self.expanded = nil }
        }
    }

    private var rows: some View {
        VStack(alignment: .leading, spacing: 0) {
            if items.isEmpty {
                Text("暂无记录").foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity).padding()
            }
            ForEach(Array(items.enumerated()), id: \.element) { index, item in
                let newDay = index == 0 || !calendar.isDate(items[index - 1].time, inSameDayAs: item.time)
                if index > 0 { Divider().padding(.leading, newDay ? 0 : 36) }
                if newDay { dayHeader(item.time) }
                HistoryRow(item: item, expanded: expanded == item) {
                    expanded = expanded == item ? nil : item
                }
                .id(item)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func dayHeader(_ time: Date) -> some View {
        Group {
            if calendar.isDateInToday(time) { Text("今天") }
            else if calendar.isDateInYesterday(time) { Text("昨天") }
            else { Text(time, format: Date.FormatStyle(date: .abbreviated, time: .omitted)) }
        }
        .font(.caption.weight(.medium)).foregroundStyle(.secondary)
        .padding(.horizontal, 12).padding(.top, 7)
    }
}

private struct HistoryRow: View {
    @Environment(\.locale) private var locale
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let item: HistoryItem
    let expanded: Bool
    let toggle: () -> Void

    private var headerAnimation: Animation? {
        guard !reduceMotion else { return nil }
        // A zero-duration reset also stops an in-flight slide if the row is closed early.
        return expanded ? .easeOut(duration: 0.14) : .linear(duration: 0)
    }

    private var statusColor: Color {
        switch item.outcome {
        case .signed: .secondary
        case .fallback: .blue
        case .failed: .red
        }
    }

    private var icon: some View {
        Group {
            switch item.outcome {
            case .signed: Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
            case .fallback: Image(systemName: "arrowshape.turn.up.right.circle.fill").foregroundStyle(.blue)
            case .failed: Image(systemName: "exclamationmark.circle.fill").foregroundStyle(.red)
            }
        }
        .font(.system(size: 15)).frame(width: 16)
        .accessibilityLabel(item.iconLabel ?? "")
        .accessibilityHidden(item.iconLabel == nil)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button(action: toggle) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 8) {
                        icon
                        Text(item.title).fontWeight(.medium)
                            .contentTransition(.identity)
                            .lineLimit(expanded ? nil : 1).truncationMode(.middle)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .clipped()
                        if let status = item.status {
                            Text(status).font(.callout).fixedSize().foregroundStyle(statusColor)
                        }
                        if !expanded {
                            Text(item.time, format: Date.FormatStyle.historyTime(locale: locale))
                                .monospacedDigit().font(.callout).foregroundStyle(.secondary).fixedSize()
                                .transition(.identity)
                        }
                        Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary)
                            .rotationEffect(.degrees(expanded ? 90 : 0)).accessibilityHidden(true)
                    }
                    .animation(headerAnimation, value: expanded)
                    if let reason = item.reason {
                        Text(reason).font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true).padding(.leading, 24)
                    }
                }
                .padding(.horizontal, 12).padding(.vertical, 9)
            }
            .modifier(RowFocus(navigates: true))
            .accessibilityValue(expanded ? "已展开" : "已折叠")
            .contextMenu {
                if let target = item.loginTarget {
                    Button(item.outcome == .fallback ? "复制主机别名" : "复制登录目标") {
                        copyToClipboard(target)
                    }
                }
            }
            if expanded { details }
        }
        .buttonStyle(PanelRowStyle(highlightsOnHover: false))
        .background(Color.primary.opacity(expanded ? 0.04 : 0))
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(item.time, format: Date.FormatStyle.historyTime(locale: locale, date: .abbreviated))
                .foregroundStyle(.secondary)
            if let note = item.note { Text(note).foregroundStyle(.secondary) }
            ForEach(item.fingerprints, id: \.label) { fingerprint in
                ClipboardButton(value: fingerprint.value) { copied in
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(fingerprint.label).foregroundStyle(.secondary)
                            if copied { Text("已复制").foregroundStyle(Color.accentColor) }
                        }
                        Text(verbatim: fingerprint.value)
                            .font(.system(.caption, design: .monospaced))
                            .lineLimit(1).truncationMode(.middle)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .modifier(RowFocus(navigates: true))
                .help("点击复制完整指纹")
                .accessibilityLabel("复制" + fingerprint.label)
                .accessibilityValue(fingerprint.value)
            }
        }
        .font(.callout)
        .fixedSize(horizontal: false, vertical: true)
        .padding(.leading, 36).padding(.trailing, 12).padding(.bottom, 12)
    }
}
