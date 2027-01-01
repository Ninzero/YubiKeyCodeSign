import Darwin
import Foundation
import Security
import SigningShared

/// Use macOS's implicit requirement, independent of any custom requirement
/// supplied by an app. For ad hoc signatures this pins the specific build.
struct GitAppRule: Codable, Equatable {
    let app: GitAppStatus.App
    private let requirement: Data

    static func signingRequirement(at url: URL) -> SecRequirement? {
        var code: SecStaticCode?, information: CFDictionary?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), nil) == errSecSuccess,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSRequirementInformation), &information) == errSecSuccess,
              let info = information as? [String: Any],
              let value = info[kSecCodeInfoImplicitDesignatedRequirement as String],
              CFGetTypeID(value as CFTypeRef) == SecRequirementGetTypeID() else { return nil }
        return (value as! SecRequirement)
    }

    init(url: URL) throws {
        var data: CFData?
        guard url.pathExtension.lowercased() == "app", let bundle = Bundle(url: url),
              let app = GitAppStatus.App(bundle: bundle), let requirement = Self.signingRequirement(at: url),
              SecRequirementCopyData(requirement, [], &data) == errSecSuccess, let data else {
            throw ServiceError("无法验证这个应用的代码签名，请选择签名有效的 Mac 应用。")
        }
        self.app = app
        self.requirement = data as Data
    }

    var codeRequirement: SecRequirement? {
        var result: SecRequirement?
        guard SecRequirementCreateWithData(requirement as CFData, [], &result) == errSecSuccess else { return nil }
        return result
    }
}

struct GitAppPolicy: Codable, Equatable {
    var enabled = false
    var rules: [GitAppRule] = []

    func status(error: String?, requestID: UUID? = nil) -> GitAppStatus {
        GitAppStatus(enabled: enabled, apps: rules.map(\.app), error: error, requestID: requestID)
    }

    private static let maxSize = 256 * 1024

    static func load(from file: URL) throws -> Self {
        let fd = open(file.path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW)
        if fd < 0 && errno == ENOENT { return Self() }
        guard fd >= 0 else { throw POSIXError(.EACCES) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard SigningHistory.isPrivateDirectory(file.deletingLastPathComponent()),
              fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == getuid(),
              info.st_mode & 0o077 == 0, (1...maxSize).contains(Int(info.st_size)),
              let data = try handle.read(upToCount: maxSize + 1), data.count == info.st_size else { throw POSIXError(.EACCES) }
        let policy = try JSONDecoder().decode(Self.self, from: data)
        guard Set(policy.rules.map(\.app.id)).count == policy.rules.count,
              policy.rules.allSatisfy({ $0.codeRequirement != nil }) else { throw POSIXError(.EINVAL) }
        return policy
    }

    mutating func apply(_ edit: GitAppEdit, to file: URL) throws {
        var next = self
        switch edit {
        case .enable(let enabled): next.enabled = enabled
        case .update(let removing, let adding):
            guard removing.isSubset(of: rules.map(\.app.id)) else { throw ServiceError("名单已变化，请重新编辑。") }
            // Keep the original signing requirements unless the user explicitly re-added the app.
            next.rules.removeAll { removing.contains($0.app.id) }
            for (id, path) in adding {
                let rule = try GitAppRule(url: URL(fileURLWithPath: path).resolvingSymlinksInPath())
                guard rule.app.id == id else { throw ServiceError("所选应用的标识已变化，请重新添加。") }
                guard !next.rules.contains(where: { $0.app.id == id }) else { throw ServiceError("此应用已在名单中。") }
                next.rules.append(rule)
            }
            next.rules.sort { $0.app.name.localizedStandardCompare($1.app.name) == .orderedAscending }
        }
        let directory = file.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        guard SigningHistory.isPrivateDirectory(directory) else { throw POSIXError(.EACCES) }
        let data = try JSONEncoder().encode(next)
        guard data.count <= Self.maxSize else { throw ServiceError("应用名单已满。") }
        try SigningHistory.writePrivateFile(data, to: file)
        self = next
    }

    /// Only a running app's main executable can identify the source. A tool
    /// under Xcode.app/Contents/Developer (notably git) isn't Xcode itself.
    func check(sourceOf helper: AgentProcess, key: Data) -> GitAppProbe {
        let unknown = GitAppProbe(application: nil, key: nil)
        var parent = helper.parent
        var host: String?
        for _ in 0..<32 {
            guard let process = AgentProcess(pid: parent) else { return unknown }
            parent = process.parent
            let executable = URL(fileURLWithPath: process.path)
            let macOS = executable.deletingLastPathComponent()
            let url = macOS.deletingLastPathComponent().deletingLastPathComponent()
            guard macOS.lastPathComponent == "MacOS", macOS.deletingLastPathComponent().lastPathComponent == "Contents",
                  url.pathExtension.lowercased() == "app" else { continue }
            // An embedded Electron helper can lead to its enclosing app,
            // but never to an unrelated app farther up the process tree.
            if let nested = url.path.range(of: ".app/Contents/", options: .caseInsensitive) {
                let outer = String(url.path[..<nested.lowerBound]) + ".app"
                guard host == nil || host == outer else { return unknown }
                host = outer
                continue
            }
            guard host == nil || host == url.path, let bundle = Bundle(url: url),
                  let main = bundle.executableURL?.resolvingSymlinksInPath() else { return unknown }
            guard main == executable.resolvingSymlinksInPath() else { continue }
            guard let app = GitAppStatus.App(bundle: bundle) else { return unknown }
            var code: SecCode?
            let attributes = [kSecGuestAttributePid: process.pid] as CFDictionary
            guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
                  SecCodeCheckValidity(code, [], nil) == errSecSuccess else { return unknown }
            let requirement = rules.first { $0.app.id == app.id }?.codeRequirement
            let allowed = requirement.map { SecCodeCheckValidity(code, [], $0) == errSecSuccess } ?? false
            guard AgentProcess(pid: process.pid) == process else { return unknown }
            return GitAppProbe(application: app.name, key: allowed ? key : nil)
        }
        return unknown
    }
}
