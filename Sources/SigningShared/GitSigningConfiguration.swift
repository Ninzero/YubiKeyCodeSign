import Darwin
import Foundation

/// Values in the order in which this Git invocation reads them, with the App's
/// temporary profile omitted. This also preserves repository and command scope.
package struct GitSigningSettings {
    package var format = "openpgp"
    package var program = "ssh-keygen"
    package var key: String?
    package var defaultKeyCommand: String?

    package init(excluding profile: URL, environment: [String: String] = ProcessInfo.processInfo.environment) throws {
        try self.init(file: nil, excluding: profile, environment: environment, neutral: false)
    }

    fileprivate init(file: URL? = nil, excluding profile: URL? = nil, environment: [String: String], neutral: Bool) throws {
        var args = file.map { ["--file", $0.path] } ?? []
        args.append("--includes")
        args += ["--null", "--show-origin", "--get-regexp", #"^(gpg\.format|gpg\.ssh\.(program|defaultkeycommand)|user\.signingkey)$"#]
        let result = try gitConfig(args, environment: environment, neutral: neutral)
        if result.status == 1 { return }
        guard result.status == 0 else { throw ServiceError("无法读取 Git 签名配置（Git \(result.status)）。") }
        let fields = result.output.split(separator: 0)
        let excluded = profile?.standardizedFileURL.resolvingSymlinksInPath().path
        for i in stride(from: 0, to: fields.count, by: 2) {
            guard i + 1 < fields.count else { throw ServiceError("Git 配置来源不完整。") }
            let origin = String(decoding: fields[i], as: UTF8.self)
            if origin.hasPrefix("file:") {
                let path = String(origin.dropFirst(5))
                if URL(fileURLWithPath: path).standardizedFileURL.resolvingSymlinksInPath().path == excluded { continue }
            }
            let item = String(decoding: fields[i + 1], as: UTF8.self).split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false)
            guard item.count == 2 else { throw ServiceError("Git 签名配置缺少值。") }
            let value = String(item[1])
            switch item[0] {
            case "gpg.format": format = value
            case "gpg.ssh.program": program = value
            case "user.signingkey": key = value
            case "gpg.ssh.defaultkeycommand": defaultKeyCommand = value
            default: break
            }
        }
    }

    package static func expandedPath(_ path: String) -> String {
        if path.hasPrefix("~/"), let home = ProcessInfo.processInfo.environment["HOME"] {
            return URL(fileURLWithPath: home, isDirectory: true).appendingPathComponent(String(path.dropFirst(2))).path
        }
        return (path as NSString).expandingTildeInPath
    }

    /// Resolve the executable without interpreting the configured program as shell input.
    package static func programURL(_ name: String) throws -> URL {
        let path = expandedPath(name)
        if path.contains("/") { return URL(fileURLWithPath: path) }
        let search = ProcessInfo.processInfo.environment["PATH"] ?? "/usr/bin:/bin"
        for entry in search.components(separatedBy: ":") {
            let url = URL(fileURLWithPath: entry.isEmpty ? "." : entry, isDirectory: true).appendingPathComponent(path)
            if FileManager.default.isExecutableFile(atPath: url.path) { return url }
        }
        throw ServiceError("找不到程序 \(name)。")
    }

    package static func isAppSigner(_ program: String, executable: URL) -> Bool {
        guard let candidate = try? programURL(program).standardizedFileURL.resolvingSymlinksInPath() else { return false }
        if candidate == executable.standardizedFileURL.resolvingSymlinksInPath() { return true }
        guard candidate.path.hasSuffix("/Contents/MacOS/git-ssh-sign") else { return false }
        let bundle = candidate.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        if let identifier = Bundle(url: bundle)?.bundleIdentifier { return identifier == "io.ninzero.YubiKeyCodeSign" }
        return bundle.lastPathComponent == "YubiKeyCodeSign.app"
    }
}

private func gitConfig(_ args: [String], environment: [String: String], neutral: Bool = true,
                       holding lock: Int32? = nil) throws -> (status: Int32, output: Data) {
    let process = Process(), output = Pipe()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
    process.arguments = ["config"] + args
    if neutral {
        process.currentDirectoryURL = URL(fileURLWithPath: "/", isDirectory: true)
        let repositoryVariables = ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_CONFIG", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"]
        process.environment = environment.filter { !repositoryVariables.contains($0.key) }
    } else {
        process.environment = environment
    }
    // A config writer can outlive a killed parent. Keep its service lease
    // until Git finishes touching the transaction's private working copy.
    process.standardInput = lock.map { FileHandle(fileDescriptor: $0, closeOnDealloc: false) } ?? FileHandle.nullDevice
    process.standardOutput = output
    process.standardError = FileHandle.standardError
    try process.run()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    return (process.terminationStatus, data)
}

/// The service owns the existing agent.lock throughout every publication and
/// withdrawal. Other processes may repair a session only after taking that lock.
package struct GitSigningConfiguration {
    package let runtime: URL
    private let support: URL
    private let environment: [String: String]
    package var profile: URL { support.appendingPathComponent("git-session.config") }
    private var receipt: URL { support.appendingPathComponent("git-include.json") }
    package var signingKey: URL { runtime.appendingPathComponent("active.pub") }

    package init(runtime: URL = SigningHistory.runtime,
                 environment: [String: String] = ProcessInfo.processInfo.environment) {
        self.runtime = runtime
        self.environment = environment
        let home = environment["HOME"].map { URL(fileURLWithPath: $0, isDirectory: true) } ?? FileManager.default.homeDirectoryForCurrentUser
        support = home.appendingPathComponent("Library/Application Support/YubiKeyCodeSign", isDirectory: true)
    }

    private struct Registration: Codable {
        let file: String
        let logicalFile: String
        let include: String
        var added = false
        var createdFile = false
        let transaction: UUID

        var temporary: String {
            URL(fileURLWithPath: file).deletingLastPathComponent().appendingPathComponent(".yksign-" + transaction.uuidString).path
        }

        // Relative includes in a symlinked .gitconfig resolve next to the
        // symlink. Git's write lock, however, belongs next to its target.
        var previewLink: URL? {
            let directory = URL(fileURLWithPath: logicalFile).deletingLastPathComponent()
            guard directory.resolvingSymlinksInPath().path != URL(fileURLWithPath: file).deletingLastPathComponent().path else { return nil }
            return directory.appendingPathComponent(".yksign-preview-" + transaction.uuidString)
        }

        // The hard link keeps the inode unique even across a crash. A lock
        // acquired subsequently by another Git process must never be removed.
        func removeTemporaryFiles() throws {
            if let previewLink, (try? FileManager.default.destinationOfSymbolicLink(atPath: previewLink.path)) == file + ".lock" {
                try FileManager.default.removeItem(at: previewLink)
            }
            for path in [temporary + ".edit.lock", temporary + ".edit"] {
                if unlink(path) != 0 && errno != ENOENT { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            }
            var ours = stat(), lock = stat()
            if lstat(temporary, &ours) != 0 {
                if errno == ENOENT { return }
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            let lockPath = file + ".lock"
            if lstat(lockPath, &lock) == 0, lock.st_dev == ours.st_dev, lock.st_ino == ours.st_ino {
                guard unlink(lockPath) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            }
            guard unlink(temporary) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        }
    }

    private func globalFile() -> URL {
        if let path = environment["GIT_CONFIG_GLOBAL"] { return URL(fileURLWithPath: path).standardizedFileURL }
        let home = support.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let dotfile = home.appendingPathComponent(".gitconfig")
        let xdg = environment["XDG_CONFIG_HOME"].flatMap { $0.isEmpty ? nil : URL(fileURLWithPath: $0) }
            ?? home.appendingPathComponent(".config")
        let other = xdg.appendingPathComponent("git/config")
        let fm = FileManager.default
        return !fm.fileExists(atPath: dotfile.path) && fm.fileExists(atPath: other.path) ? other : dotfile
    }

    private func quoted(_ value: String) throws -> String {
        guard !value.contains("\0"), !value.contains("\r") else { throw ServiceError("Git 配置路径包含无效字符。") }
        let escaped = value.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
            .replacingOccurrences(of: "\t", with: "\\t")
        return "\"\(escaped)\""
    }

    private func selectsHardware(_ settings: GitSigningSettings, helper: URL) -> Bool {
        settings.format == "ssh" && settings.program == helper.path && settings.key == signingKey.path
    }

    package func activate(helper: URL, include: URL, holding lock: Int32) throws {
        try withdraw(holding: lock)
        let fm = FileManager.default
        guard fm.isExecutableFile(atPath: helper.path), fm.isReadableFile(atPath: include.path) else {
            throw ServiceError("应用内的 Git 签名入口或配置文件不完整。")
        }
        try fm.createDirectory(at: support, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        guard SigningHistory.isPrivateDirectory(support) else { throw ServiceError("应用的 Git 配置目录权限无效。") }
        let original = try GitSigningSettings(environment: environment, neutral: true)
        if GitSigningSettings.isAppSigner(original.program, executable: helper) {
            throw ServiceError("Git 仍直接使用旧版 git-ssh-sign。请先把全局 gpg.ssh.program 恢复为原 SSH 程序，使用 Git 默认程序时可移除旧值，再重新开启接管。")
        }

        let logicalFile = globalFile()
        let file = logicalFile.resolvingSymlinksInPath()
        let reference = include.path
        let content = try "[gpg]\n\tformat = ssh\n[gpg \"ssh\"]\n\tprogram = \(quoted(helper.path))\n[user]\n\tsigningkey = \(quoted(signingKey.path))\n"
        // Journal before publishing anything. Git ignores a missing include.
        let record = Registration(file: file.path, logicalFile: logicalFile.path, include: reference, transaction: UUID())
        try JSONEncoder().encode(record).write(to: receipt, options: .atomic)
        do {
            try Data(content.utf8).write(to: profile, options: .atomic)
            try updateReference(record, adding: helper, holding: lock)
            let effective = try GitSigningSettings(environment: environment, neutral: true)
            guard selectsHardware(effective, helper: helper) else { throw ServiceError("Git 全局签名配置已变化，请重试接管。") }
        } catch {
            try withdraw(holding: lock)
            throw error
        }
    }

    private func contains(_ include: String, in file: URL) throws -> Bool {
        if try !Self.exists(file) { return false }
        let result = try gitConfig(["--file", file.path, "--no-includes", "-z", "--get-all", "include.path"], environment: environment)
        guard result.status == 0 || result.status == 1 else { throw ServiceError("无法读取 \(file.path)（Git \(result.status)）。") }
        return result.output.split(separator: 0).contains { String(decoding: $0, as: UTF8.self) == include }
    }

    private static func exists(_ file: URL) throws -> Bool {
        var info = stat()
        if lstat(file.path, &info) == 0 { return true }
        if errno == ENOENT { return false }
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }

    /// git config --add inserts into an existing [include] section, even if a
    /// subsequent [gpg] section would override it. Insert our own section under
    /// Git's normal lockfile convention, leaving directory-specific rules later.
    private func updateReference(_ record: Registration, adding helper: URL?, holding serviceLock: Int32) throws {
        let file = URL(fileURLWithPath: record.file)
        let lock = record.file + ".lock"
        let fd = open(record.temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw ServiceError("无法创建 Git 配置临时文件：\(String(cString: strerror(errno)))") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? record.removeTemporaryFiles() }
        guard link(record.temporary, lock) == 0 else { throw ServiceError("无法锁定 Git 配置 \(file.path)：\(String(cString: strerror(errno)))") }
        var data = Data()
        var info = stat()
        if lstat(file.path, &info) == 0 {
            guard (info.st_mode & S_IFMT) == S_IFREG else { throw ServiceError("Git 配置不是普通文件：\(file.path)") }
            data = try Data(contentsOf: file)
        } else if errno != ENOENT { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }

        func write(_ bytes: Data) throws {
            try handle.truncate(atOffset: 0)
            try handle.seek(toOffset: 0)
            try handle.write(contentsOf: bytes)
        }
        if let helper {
            if try contains(record.include, in: file) {
                let effective = try GitSigningSettings(environment: environment, neutral: true)
                guard selectsHardware(effective, helper: helper) else {
                    throw ServiceError("全局配置中已有此应用的 include，但后续设置覆盖了它。请检查 include 顺序。")
                }
                return
            }
            var ownership = record
            ownership.added = true
            ownership.createdFile = info.st_mode == 0
            try JSONEncoder().encode(ownership).write(to: receipt, options: .atomic)
            let block = try "[include]\n\tpath = \(quoted(record.include))\n"
            let preview = record.previewLink ?? URL(fileURLWithPath: lock)
            if let link = record.previewLink { try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: lock) }
            var found = false
            for position in Self.insertionPoints(in: data) {
                var candidate = data
                let prefix = position > 0 && data[position - 1] != 10 ? "\n" : ""
                candidate.insert(contentsOf: (prefix + block).utf8, at: position)
                try write(candidate)
                let effective = try GitSigningSettings(file: preview, environment: environment, neutral: true)
                if selectsHardware(effective, helper: helper) {
                    found = true
                    break
                }
            }
            guard found else { throw ServiceError("Git 没有读取应用的签名配置，请检查全局 include 规则。") }
        } else {
            // Let Git remove the exact value even if the user has moved the
            // directive or added other paths to the same [include] section.
            let draft = URL(fileURLWithPath: record.temporary + ".edit")
            try write(data)
            guard link(record.temporary, draft.path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            let result = try gitConfig(["--file", draft.path, "--no-includes", "--fixed-value", "--unset-all", "include.path", record.include],
                                       environment: environment, holding: serviceLock)
            guard (result.status == 0 || result.status == 5), try !contains(record.include, in: draft) else {
                throw ServiceError("签名覆盖已撤下，Git 引用尚未清理。请检查 \(file.path) 后重试。")
            }
            let edited = try Data(contentsOf: draft)
            if edited.isEmpty && record.createdFile {
                if unlink(file.path) != 0 && errno != ENOENT { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
                return
            }
            try write(edited)
        }
        if info.st_mode != 0, fchmod(fd, info.st_mode & 0o777) != 0 { throw POSIXError(.EACCES) }
        try handle.synchronize()
        try handle.close()
        guard rename(lock, file.path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    }

    // Try before conditional includes first. If later unconditional settings
    // would mask the profile, let Git's own parser select the next position.
    private static func insertionPoints(in data: Data) -> [Int] {
        var positions: [Int] = []
        var position = data.startIndex
        var continued = false
        while position < data.endIndex {
            let end = data[position...].firstIndex(of: 10) ?? data.endIndex
            let line = data[position..<end]
            let section = String(decoding: line, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !continued && (section.hasPrefix("[includeif ") || section.hasPrefix("[includeif\t") || section.hasPrefix("[includeif.")) {
                positions.append(position)
            }
            continued = line.reversed().prefix(while: { $0 == 92 }).count % 2 == 1
            position = end == data.endIndex ? end : end + 1
        }
        return positions + [data.endIndex]
    }

    package func withdraw(holding lock: Int32) throws {
        guard try Self.exists(receipt) || Self.exists(profile) else { return }
        guard SigningHistory.isPrivateDirectory(support) else { throw ServiceError("应用的 Git 配置目录权限无效。") }
        if unlink(profile.path) != 0 && errno != ENOENT { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        guard try Self.exists(receipt) else { return }
        let record = try JSONDecoder().decode(Registration.self, from: Data(contentsOf: receipt))
        try record.removeTemporaryFiles()
        let file = URL(fileURLWithPath: record.file)
        if record.added, try contains(record.include, in: file) {
            try updateReference(record, adding: nil, holding: lock)
        }
        try record.removeTemporaryFiles()
        try FileManager.default.removeItem(at: receipt)
    }

    package func acquireServiceLock() throws -> Int32? {
        if try !Self.exists(runtime) {
            if mkdir(runtime.path, 0o700) != 0 && errno != EEXIST { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EACCES) }
        }
        guard SigningHistory.isPrivateDirectory(runtime) else { throw ServiceError("签名服务目录权限无效。") }
        let path = runtime.appendingPathComponent("agent.lock").path
        let flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
        var fd = open(path, flags)
        if fd < 0 && errno == ENOENT { fd = open(path, flags | O_CREAT, 0o600) }
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EACCES) }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid() else {
            close(fd)
            throw ServiceError("签名服务的实例锁无效。")
        }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            let error = errno
            close(fd)
            if error == EWOULDBLOCK { return nil }
            throw POSIXError(POSIXErrorCode(rawValue: error) ?? .EIO)
        }
        return fd
    }

    /// The kernel releases this flock on exit, including SIGKILL. A sandbox
    /// denying socket access must never be mistaken for a dead service.
    package func recoverIfAbandoned() throws -> Bool {
        guard try Self.exists(receipt) || Self.exists(profile), let fd = try acquireServiceLock() else { return false }
        defer { close(fd) }
        guard try Self.exists(receipt) || Self.exists(profile) else { return false }
        try withdraw(holding: fd)
        return true
    }
}
