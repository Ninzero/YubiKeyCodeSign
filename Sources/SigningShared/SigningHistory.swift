import Darwin
import Foundation

package enum SigningOutcome: String, Codable, Sendable {
    case signed, failed, fallback
}

package enum SigningReason: String, Codable {
    case signed, hardwareFailed, keyMismatch, noSession, unsafeRuntime, unreadableKey, agentUnreachable, agentRefused
    case unsupportedRequest, inputUnavailable, signatureExists, outputFailed, fallbackUnavailable, retryOriginal
    case appNotAllowed, unknownApp

    package var outcome: SigningOutcome {
        switch self {
        case .signed: .signed
        case .hardwareFailed, .outputFailed, .fallbackUnavailable, .retryOriginal: .failed
        case .keyMismatch, .noSession, .unsafeRuntime, .unreadableKey, .agentUnreachable, .agentRefused,
             .unsupportedRequest, .inputUnavailable, .signatureExists, .appNotAllowed, .unknownApp: .fallback
        }
    }

    package var action: String {
        switch outcome {
        case .signed: "YubiKey 已签名"
        case .failed: "签名失败"
        case .fallback: "转交原 SSH 签名程序"
        }
    }

    package var explanation: String {
        switch self {
        case .signed: return "YubiKey 已返回 SSH 签名"
        case .hardwareFailed: return "YubiKey 签名已取消或未完成，本次不会转交其他签名程序。"
        case .keyMismatch: return "Git 请求的公钥与当前 YubiKey 签名公钥不匹配"
        case .noSession: return "没有可用的 YubiKey 签名会话"
        case .unsafeRuntime: return "签名服务目录的类型、所有者或权限异常"
        case .unreadableKey: return "无法从 Git 提供的签名密钥读取 SSH 公钥"
        case .agentUnreachable: return "当前进程无法连接 YubiKey 签名 socket"
        case .agentRefused: return "签名服务未列出请求的公钥"
        case .appNotAllowed: return "来源应用不在白名单中或代码签名已变化"
        case .unknownApp: return "无法确认 Git 签名的来源应用"
        case .unsupportedRequest: return "该签名请求超出 YubiKey Helper 支持的参数范围"
        case .inputUnavailable: return "无法读取待签名文件"
        case .signatureExists: return "目标签名文件已存在"
        case .outputFailed: return "无法读写签名输入或输出"
        case .fallbackUnavailable: return "无法使用原 SSH 签名程序或密钥"
        case .retryOriginal: return "请按原 Git 签名配置重试"
        }
    }
}

package struct SigningEvent: Codable, Equatable {
    package let time: Date
    package let reason: SigningReason
    package let requested: String?
    package let active: String?
    package let application: String?

    package var description: String {
        var line = "\(time.formatted(date: .abbreviated, time: .standard))  \(reason.action) · \(reason.explanation)"
        if let application { line += "\n  来源  " + application }
        if let requested { line += "\n  Git  \(requested)" }
        if let active { line += "\n  PIV  \(active)" }
        return line
    }
}

package struct SigningHistory: Sendable {
    package static let current = SigningHistory(
        home: FileManager.default.homeDirectoryForCurrentUser,
        runtime: URL(fileURLWithPath: "/private/tmp/io.ninzero.YubiKeyCodeSign.\(getuid())", isDirectory: true)
    )
    package static let limit = 20
    private static let maxBytes = 32_768
    package let directory: URL
    package let runtime: URL

    package init(home: URL, runtime: URL) {
        directory = home.appendingPathComponent("Library/Application Support/YubiKeyCodeSign", isDirectory: true)
        self.runtime = runtime
    }

    package static func isPrivateDirectory(_ dir: URL) -> Bool {
        var info = stat()
        return lstat(dir.path, &info) == 0 && (info.st_mode & S_IFMT) == S_IFDIR
            && info.st_uid == getuid() && (info.st_mode & 0o077) == 0
    }

    private var gitFile: URL { directory.appendingPathComponent("git-history.json") }
    private var loginFile: URL { directory.appendingPathComponent("ssh-history.json") }
    private var legacyFile: URL { runtime.appendingPathComponent("routes.json") }

    // The Git file is ordered oldest first, as in the original helper.
    package func recent() -> [SigningEvent] {
        migrateGit()
        // If a writer holds either lock, show the last complete snapshots.
        // Read the old file first in case migration finishes between reads.
        let legacy: [SigningEvent] = Self.read(legacyFile) ?? []
        return Self.merge(legacy, with: Self.read(gitFile) ?? [])
    }

    package func record(_ reason: SigningReason, requested: String?, active: String?, application: String? = nil) {
        let event = SigningEvent(time: Date(), reason: reason, requested: requested, active: active, application: application)
        // Success on stdout is an SSH signature. Diagnostic output must stay separate.
        if ProcessInfo.processInfo.environment["YKSIGN_TRACE"] == "1" {
            try? FileHandle.standardError.write(contentsOf: Data(("YubiKeyCodeSign  " + event.description + "\n").utf8))
        }
        migrateGit()
        withGitLock {
            guard var events: [SigningEvent] = Self.read(gitFile) else { return }
            events.append(event)
            _ = write(Array(events.suffix(Self.limit)), to: gitFile)
        }
    }

    // An older helper may still be running. Hold its lock through removal,
    // and merge overlapping snapshots in case a previous cleanup failed.
    package func migrateGit() {
        guard Self.isPrivateDirectory(runtime), FileManager.default.fileExists(atPath: legacyFile.path) else { return }
        Self.withLock(runtime.appendingPathComponent("routes.lock"), wait: false) {
            guard let legacy: [SigningEvent] = Self.read(legacyFile), !legacy.isEmpty else { return }
            withGitLock(wait: false) {
                guard let current: [SigningEvent] = Self.read(gitFile) else { return }
                if write(Self.merge(legacy, with: current), to: gitFile) {
                    unlink(legacyFile.path)
                }
            }
        }
    }

    private static func merge(_ legacy: [SigningEvent], with current: [SigningEvent]) -> [SigningEvent] {
        let missing = legacy.filter { !current.contains($0) }
        let events = missing.isEmpty ? current : (missing + current).sorted { $0.time < $1.time }
        return Array(events.suffix(limit))
    }

    package func recentLogins() -> [LoginEvent] {
        let events: [LoginEvent] = Self.read(loginFile) ?? []
        return Array(events.prefix(Self.limit))
    }

    fileprivate func saveLogins(_ events: [LoginEvent]) {
        guard prepareDirectory() else { return }
        _ = write(events, to: loginFile)
    }

    private func prepareDirectory() -> Bool {
        if Self.isPrivateDirectory(directory) { return true }
        // Concurrent first launches can race at any missing path component.
        // Create each with its final permissions and accept another writer winning.
        let support = directory.deletingLastPathComponent()
        for dir in [support.deletingLastPathComponent(), support, directory] {
            guard mkdir(dir.path, 0o700) == 0 || errno == EEXIST else { return false }
        }
        return Self.isPrivateDirectory(directory)
    }

    private func withGitLock(wait: Bool = true, _ body: () -> Void) {
        guard prepareDirectory() else { return }
        Self.withLock(directory.appendingPathComponent("git-history.lock"), wait: wait, body)
    }

    private static func withLock(_ lock: URL, wait: Bool, _ body: () -> Void) {
        let fd = open(lock.path, O_CREAT | O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid(),
              flock(fd, wait ? LOCK_EX : LOCK_EX | LOCK_NB) == 0 else { return }
        body()
    }

    // Distinguish a missing file (empty) from an unreadable one (nil) so
    // migration never replaces a history it couldn't read.
    private static func read<Event: Decodable>(_ url: URL) -> [Event]? {
        guard isPrivateDirectory(url.deletingLastPathComponent()) else { return nil }
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return errno == ENOENT ? [] : nil }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid(),
              info.st_size <= maxBytes, let data = try? file.read(upToCount: maxBytes + 1),
              data.count == info.st_size else { return nil }
        return try? JSONDecoder().decode([Event].self, from: data)
    }

    private func write<Event: Encodable>(_ events: [Event], to url: URL) -> Bool {
        guard let data = try? JSONEncoder().encode(events), data.count <= Self.maxBytes else { return false }
        do {
            try Self.writePrivateFile(data, to: url)
            return true
        } catch { return false } // Signing does not depend on diagnostic storage.
    }

    package static func writePrivateFile(_ data: Data, to url: URL) throws {
        // mkstemp creates a 0600 file. Readers see either complete version.
        var name = Array(url.deletingLastPathComponent().appendingPathComponent(".yksign.XXXXXXXX").path.utf8CString)
        let temp = mkstemp(&name)
        guard temp >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        let file = FileHandle(fileDescriptor: temp, closeOnDealloc: true)
        let path = name.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
        defer { unlink(path) }
        try file.write(contentsOf: data)
        try file.close()
        guard rename(path, url.path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    }
}

// One service holds agent.lock and owns the SSH history across login sessions.
// Keep live events in memory even if diagnostic storage is unavailable.
package struct LoginHistory {
    private let store: SigningHistory
    package private(set) var recent: [LoginEvent]

    package init(store: SigningHistory) {
        self.store = store
        recent = store.recentLogins()
    }

    package mutating func record(_ outcome: SigningOutcome, target: String, fingerprint: String? = nil,
                                 hostFingerprint: String? = nil, at time: Date = Date()) {
        let event = LoginEvent(time: time, outcome: outcome, target: target, fingerprint: fingerprint,
                               hostFingerprint: hostFingerprint)
        recent.insert(event, at: 0)
        if recent.count > SigningHistory.limit { recent.removeLast() }
        store.saveLogins(recent)
    }
}
