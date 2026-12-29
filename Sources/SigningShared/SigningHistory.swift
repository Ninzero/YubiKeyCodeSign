import Darwin
import Foundation

package enum SigningOutcome: String, Codable, Sendable {
    case signed, failed, fallback
}

package enum SigningReason: String, Codable {
    case signed, hardwareFailed, keyMismatch, noSession, unsafeRuntime, unreadableKey, agentUnreachable, agentRefused
    case unsupportedRequest, inputUnavailable, signatureExists, outputFailed, fallbackUnavailable, retryOriginal

    package var outcome: SigningOutcome {
        switch self {
        case .signed: .signed
        case .hardwareFailed, .outputFailed, .fallbackUnavailable, .retryOriginal: .failed
        case .keyMismatch, .noSession, .unsafeRuntime, .unreadableKey, .agentUnreachable, .agentRefused,
             .unsupportedRequest, .inputUnavailable, .signatureExists: .fallback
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
        case .unsupportedRequest: return "该签名请求超出 YubiKey Helper 支持的参数范围"
        case .inputUnavailable: return "无法读取待签名文件"
        case .signatureExists: return "目标签名文件已存在"
        case .outputFailed: return "无法读写签名输入或输出"
        case .fallbackUnavailable: return "无法使用原 SSH 签名程序或密钥"
        case .retryOriginal: return "请按原 Git 签名配置重试"
        }
    }
}

package struct SigningEvent: Codable {
    package let time: Date
    package let reason: SigningReason
    package let requested: String?
    package let active: String?

    package var description: String {
        var line = "\(time.formatted(date: .abbreviated, time: .standard))  \(reason.action) · \(reason.explanation)"
        if let requested { line += "\n  Git  \(requested)" }
        if let active { line += "\n  PIV  \(active)" }
        return line
    }
}

package enum SigningHistory {
    package static var runtime: URL {
        URL(fileURLWithPath: "/private/tmp/io.ninzero.YubiKeyCodeSign.\(getuid())", isDirectory: true)
    }

    package static func isPrivateDirectory(_ dir: URL) -> Bool {
        var info = stat()
        return lstat(dir.path, &info) == 0 && (info.st_mode & S_IFMT) == S_IFDIR
            && info.st_uid == getuid() && (info.st_mode & 0o077) == 0
    }

    package static func recent(in dir: URL) -> [SigningEvent] {
        guard isPrivateDirectory(dir) else { return [] }
        let fd = open(dir.appendingPathComponent("routes.json").path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return [] }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid(),
              info.st_size <= 32_768, let data = try? file.readToEnd() else { return [] }
        return (try? JSONDecoder().decode([SigningEvent].self, from: data)) ?? []
    }

    package static func record(_ reason: SigningReason, requested: String?, active: String?, in dir: URL) {
        let event = SigningEvent(time: Date(), reason: reason, requested: requested, active: active)
        // Success on stdout is an SSH signature. Diagnostic output must stay separate.
        if ProcessInfo.processInfo.environment["YKSIGN_TRACE"] == "1" {
            try? FileHandle.standardError.write(contentsOf: Data(("YubiKeyCodeSign  " + event.description + "\n").utf8))
        }
        if mkdir(dir.path, 0o700) != 0 && errno != EEXIST { return }
        guard isPrivateDirectory(dir) else { return }
        let fd = open(dir.appendingPathComponent("routes.lock").path, O_CREAT | O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == getuid(),
              flock(fd, LOCK_EX) == 0 else { return }
        let events = Array(recent(in: dir).suffix(19)) + [event]
        guard let data = try? JSONEncoder().encode(events) else { return }
        // mkstemp creates a 0600 file. Readers see either complete version.
        var name = Array(dir.appendingPathComponent(".routes.XXXXXXXX").path.utf8CString)
        let temp = mkstemp(&name)
        guard temp >= 0 else { return }
        let file = FileHandle(fileDescriptor: temp, closeOnDealloc: true)
        let path = name.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
        defer { unlink(path) }
        do {
            try file.write(contentsOf: data)
            try file.close()
            _ = rename(path, dir.appendingPathComponent("routes.json").path)
        } catch { /* Signing does not depend on diagnostic storage. */ }
    }
}
