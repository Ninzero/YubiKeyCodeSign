import AppKit
import SigningShared
import SwiftUI

extension PanelPageView {
    var gitApps: some View {
        VStack(alignment: .leading, spacing: surface == .sectionWindow ? 10 : 12) {
            if model.canEditGitApps, let list = status.gitApps {
                let token = status.token
                section {
                    Toggle(isOn: Binding(get: { model.status.gitApps?.enabled == true }, set: { enabled in
                        guard model.status.token == token else { return }
                        model.send(.setGitApps, gitAppEdit: .enable(enabled))
                    })) {
                        rowLabel("仅允许指定应用", icon: "checkmark.shield")
                    }
                    .padding(.horizontal, 12).frame(height: 38)
                    .toggleStyle(.switch).controlSize(.small)
                }
                allowlist(list.apps, id: \.id, noun: "应用", emptyIcon: "square.grid.2x2",
                          caption: list.scopeDescription) { app in
                    GitAppIcon(id: app.id).frame(width: 20, height: 20)
                    Text(verbatim: app.name).help(app.id)
                } edit: {
                    guard model.status.token == token, model.canEditGitApps else { return }
                    dismissPopover()
                    model.editGitApps()
                }
            } else {
                hint("连接签名服务后可管理应用。")
            }
        }
        .disabled(model.authenticating || model.savingGitApps || status.savingBindings)
    }
}

private struct GitAppIcon: View {
    let id: String
    var path: String?

    var body: some View {
        if let path = path ?? NSWorkspace.shared.urlForApplication(withBundleIdentifier: id)?.path {
            Image(nsImage: NSWorkspace.shared.icon(forFile: path)).resizable()
        } else {
            Image(systemName: "app").resizable().scaledToFit().foregroundStyle(.secondary)
        }
    }
}

struct GitAppDraft {
    private(set) var apps: [GitAppStatus.App]
    private(set) var additions: [String: String] = [:]
    private var removals = Set<String>()

    init(apps: [GitAppStatus.App]) { self.apps = apps }

    var edit: GitAppEdit? {
        guard !removals.isEmpty || !additions.isEmpty else { return nil }
        return .update(removing: removals, adding: additions)
    }

    mutating func add(_ urls: [URL]) throws {
        var next = self
        for url in urls {
            let resolved = url.resolvingSymlinksInPath()
            guard resolved.pathExtension.lowercased() == "app", let bundle = Bundle(url: resolved),
                  let app = GitAppStatus.App(bundle: bundle) else {
                throw ServiceError("无法读取应用信息，请选择有效的 Mac 应用。")
            }
            guard !next.apps.contains(where: { $0.id == app.id }) else {
                throw ServiceError("“\(app.name)”已在名单中。如需更新签名身份，请先移除再添加。")
            }
            next.additions[app.id] = resolved.path
            next.apps.append(app)
        }
        next.apps.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        self = next
    }

    mutating func remove(_ id: String) {
        apps.removeAll { $0.id == id }
        if additions.removeValue(forKey: id) == nil { removals.insert(id) }
    }
}

struct GitAppEditor: View {
    typealias DraftState = State<GitAppDraft>
    typealias ErrorState = State<String?>
    @DraftState var draft: GitAppDraft
    @ErrorState private var selectionError: String? = nil
    @ObservedObject var model: SigningModel
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("选择允许使用 YubiKey 签名的应用。")
            List(draft.apps) { app in
                HStack(spacing: 10) {
                    GitAppIcon(id: app.id, path: draft.additions[app.id]).frame(width: 30, height: 30)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(verbatim: app.name).fontWeight(.medium)
                        Text(verbatim: app.id).font(.callout).foregroundStyle(.secondary)
                    }
                    .lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Button {
                        selectionError = nil
                        draft.remove(app.id)
                    } label: { Image(systemName: "minus.circle") }
                        .buttonStyle(.borderless)
                        .help("移除 \(app.name)")
                        .accessibilityLabel("移除 \(app.name)")
                }
                .padding(.vertical, 4)
            }
            .listStyle(.inset)
            .frame(height: 180)
            .clipShape(RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(.quaternary))
            .overlay {
                if draft.apps.isEmpty { Text("尚未添加应用").foregroundStyle(.secondary) }
            }
            Text("允许终端或编辑器后，其中的脚本和扩展也可能请求签名。")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let error = selectionError ?? model.status.gitApps?.error {
                Text(error).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button {
                    model.chooseGitApps { urls in
                        do {
                            try draft.add(urls)
                            selectionError = nil
                        } catch { selectionError = error.localizedDescription }
                    }
                } label: { Label("添加应用…", systemImage: "plus") }
                Spacer()
                if model.savingGitApps { ProgressView().controlSize(.small) }
                Button("取消", action: close).keyboardShortcut(.cancelAction)
                Button("保存") {
                    guard let edit = draft.edit else { return }
                    selectionError = nil
                    model.send(.setGitApps, gitAppEdit: edit, requestID: UUID())
                }
                .disabled(draft.edit == nil)
                .keyboardShortcut("s", modifiers: .command)
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 480)
        .disabled(!model.canEditGitApps || model.authenticating || model.savingGitApps || model.status.savingBindings)
    }
}
