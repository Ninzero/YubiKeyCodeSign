import SigningShared
import CryptoKit
import Darwin
import Foundation

private let sshKeygen = "/usr/bin/ssh-keygen"

private struct Request {
    let key: String
    let keyIndex: Int
    let options: [String]
    let input: String?

    init?(_ args: [String]) {
        var i = 0, mode = "", namespace = ""
        var keyIndex: Int?
        var options: [String] = []
        var positional: [String] = []
        while i < args.count {
            let flag = args[i]
            if flag == "--" {
                positional += args.dropFirst(i + 1)
                break
            } else if ["-Y", "-n", "-f", "-O"].contains(flag) && i + 1 < args.count {
                let value = args[i + 1]
                options.append(contentsOf: [flag, value])
                if flag == "-Y" { mode = value }
                if flag == "-n" { namespace = value }
                if flag == "-f" { keyIndex = i + 1 }
                i += 2
            } else if ["-U", "-q"].contains(flag) {
                options.append(flag)
                i += 1
            } else if !flag.hasPrefix("-") || flag == "-" {
                positional.append(flag)
                i += 1
            } else { return nil }
        }
        guard mode == "sign", namespace == "git", let keyIndex, !args[keyIndex].isEmpty, positional.count <= 1 else { return nil }
        self.key = args[keyIndex]
        self.keyIndex = keyIndex
        self.options = options.contains("-U") ? options : options + ["-U"]
        self.input = positional.first.flatMap { $0 == "-" ? nil : $0 }
    }
}

private func belongsToUser(_ url: URL, kind: mode_t) -> Bool {
    var info = stat()
    return lstat(url.path, &info) == 0 && (info.st_mode & S_IFMT) == kind && info.st_uid == getuid()
}

private struct PublicIdentity: Equatable {
    let blob: Data
    let algorithm: String
    var fingerprint: String {
        "SHA256:" + Data(SHA256.hash(data: blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    init?(_ text: String) {
        guard let line = text.split(whereSeparator: \.isNewline).first else { return nil }
        let words = line.split(whereSeparator: \.isWhitespace)
        guard words.count >= 2, words[0].utf8.count < 128,
              let decoded = Data(base64Encoded: String(words[1])) else { return nil }
        let prefix = Data([0, 0, 0, UInt8(words[0].utf8.count)] + words[0].utf8)
        guard decoded.count > prefix.count, decoded.starts(with: prefix) else { return nil }
        blob = decoded
        algorithm = String(words[0])
    }

    static func fromFile(_ path: String) -> Self? {
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              let data = try? file.read(upToCount: 16_384), let text = String(data: data, encoding: .utf8) else { return nil }
        return Self(text)
    }
}

private struct HardwareRoute {
    let requested: PublicIdentity?
    let active: PublicIdentity?
    let issue: SigningReason?

    init(requested: PublicIdentity?, runtime: URL) {
        self.requested = requested
        guard SigningHistory.isPrivateDirectory(runtime) else {
            active = nil
            issue = FileManager.default.fileExists(atPath: runtime.path) ? .unsafeRuntime : .noSession
            return
        }
        let identity = runtime.appendingPathComponent("active.pub")
        active = belongsToUser(identity, kind: S_IFREG) ? PublicIdentity.fromFile(identity.path) : nil
        guard let active, active.algorithm == "ssh-ed25519",
              belongsToUser(runtime.appendingPathComponent("agent.sock"), kind: S_IFSOCK) else {
            issue = .noSession
            return
        }
        guard let requested else { issue = .unreadableKey; return }
        issue = active == requested ? nil : .keyMismatch
    }
}

private func agentEnvironment(_ runtime: URL) -> [String: String] {
    var env = ProcessInfo.processInfo.environment
    env["SSH_AUTH_SOCK"] = runtime.appendingPathComponent("agent.sock").path
    env["SSH_ASKPASS_REQUIRE"] = "never"
    return env
}

// List identities without requesting a signature, including when diagnosing socket access.
private func checkAgent(_ runtime: URL, expected: PublicIdentity?) -> SigningReason? {
    let command = Process()
    command.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
    command.arguments = ["-L"]
    command.environment = agentEnvironment(runtime)
    command.standardInput = FileHandle.nullDevice
    command.standardError = FileHandle.nullDevice
    let output = Pipe()
    command.standardOutput = output
    do { try command.run() } catch { return .agentUnreachable }
    let keys = output.fileHandleForReading.readDataToEndOfFile()
    command.waitUntilExit()
    if command.terminationStatus == 2 { return .agentUnreachable }
    guard command.terminationStatus == 0, let expected,
          String(decoding: keys, as: UTF8.self).split(whereSeparator: \.isNewline)
            .contains(where: { PublicIdentity(String($0)) == expected }) else { return .agentRefused }
    return nil
}

private func signWithHardware(_ request: Request, source: FileHandle, runtime: URL) -> Data? {
    let command = Process()
    command.executableURL = URL(fileURLWithPath: sshKeygen)
    command.arguments = request.options
    command.environment = agentEnvironment(runtime)
    let output = Pipe()
    command.standardInput = source
    command.standardOutput = output
    command.standardError = FileHandle.nullDevice
    do { try command.run() } catch { return nil }
    let signature = output.fileHandleForReading.readDataToEndOfFile()
    command.waitUntilExit()
    guard command.terminationStatus == 0, signature.starts(with: Data("-----BEGIN SSH SIGNATURE-----".utf8)) else { return nil }
    return signature
}

// Install a complete signature without replacing a previous file.
private func publish(_ signature: Data, nextTo input: String) throws {
    let target = URL(fileURLWithPath: input + ".sig")
    var pattern = Array(target.deletingLastPathComponent().appendingPathComponent(".yksign.XXXXXXXX").path.utf8CString)
    let fd = mkstemp(&pattern)
    guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    let temp = pattern.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
    defer { unlink(temp) }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    try file.write(contentsOf: signature)
    try file.close()
    guard link(temp, target.path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
}

private func rewindableInput() throws -> FileHandle {
    var pattern = Array(FileManager.default.temporaryDirectory.appendingPathComponent("yksign.XXXXXXXX").path.utf8CString)
    let fd = mkstemp(&pattern)
    guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    unlink(pattern)
    let input = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    while let data = try FileHandle.standardInput.read(upToCount: 65536), !data.isEmpty {
        try input.write(contentsOf: data)
    }
    try input.seek(toOffset: 0)
    return input
}

package enum GitSigner {
    private static func gitValue(_ args: [String]) -> String? {
        let git = Process()
        git.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        git.arguments = args
        git.standardInput = FileHandle.nullDevice
        git.standardError = FileHandle.nullDevice
        let output = Pipe()
        git.standardOutput = output
        do { try git.run() } catch { return nil }
        let bytes = output.fileHandleForReading.readDataToEndOfFile()
        git.waitUntilExit()
        guard git.terminationStatus == 0 else { return nil }
        return String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: .newlines)
    }

    private static func diagnose(runtime: URL) {
        let root = gitValue(["rev-parse", "--show-toplevel"])
        let program = gitValue(["config", "--get", "gpg.ssh.program"]) ?? "ssh-keygen"
        let format = gitValue(["config", "--get", "gpg.format"]) ?? "openpgp"
        let autoSigns = gitValue(["config", "--type=bool", "--get", "commit.gpgsign"]) == "true"
        print("Git 工作目录  " + (root ?? FileManager.default.currentDirectoryPath))
        print("SSH 签名程序  " + program)
        print("签名格式  " + format + "    自动提交签名  " + (autoSigns ? "开启" : "关闭"))
        let executable = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
        if URL(fileURLWithPath: program).resolvingSymlinksInPath() != executable || format != "ssh" {
            print("当前 Git 配置有其他签名入口。以下预检适用于直接调用本 Helper 的 SSH 签名请求。")
        }
        var requested: PublicIdentity?
        let configuredKey = gitValue(["config", "--get", "user.signingkey"])
        if let setting = configuredKey {
            if setting.hasPrefix("key::") {
                requested = PublicIdentity(String(setting.dropFirst(5)))
            } else if let literal = PublicIdentity(setting) {
                requested = literal
            } else {
                let path = (setting as NSString).expandingTildeInPath
                let base = URL(fileURLWithPath: root ?? FileManager.default.currentDirectoryPath, isDirectory: true)
                requested = PublicIdentity.fromFile(URL(fileURLWithPath: path, relativeTo: base).path)
            }
        } else {
            print("未设置 user.signingkey。Git 在提交时选择的动态公钥可在签名记录中查看。")
        }
        let route = HardwareRoute(requested: requested, runtime: runtime)
        print("Git 请求公钥  " + (requested?.fingerprint ?? "未知"))
        print("已解锁的 9E   " + (route.active?.fingerprint ?? "无"))
        if configuredKey == nil && route.issue != .noSession {
            print("需要实际签名请求才能确定路由。")
        } else if let issue = route.issue ?? checkAgent(runtime, expected: requested) {
            let config = GitSigningConfiguration(runtime: runtime)
            if let fallback = try? SSHFallback(profile: config.profile) {
                if fallback.legacy || fallback.settings.format == "ssh" {
                    print("预计转交 " + (fallback.legacy ? "1Password" : fallback.settings.program) + " · " + issue.explanation)
                } else {
                    print("原签名格式为 " + fallback.settings.format + " · " + issue.explanation)
                }
            }
        } else {
            print("预计使用 YubiKey · 签名服务已列出匹配的 9E 公钥")
        }
    }

    package static func run(_ args: [String], runtime: URL) throws {
        guard ProcessInfo.processInfo.environment["YKSIGN_SSH_HANDOFF"] == nil else {
            throw ServiceError("原 SSH 签名程序再次调用了 git-ssh-sign，请检查 gpg.ssh.program。")
        }
        if args == ["--diagnose"] { diagnose(runtime: runtime); return }
        if args == ["--recent"] {
            let recent = SigningHistory.recent(in: runtime)
            print(recent.isEmpty ? "暂无可读取的签名记录" : recent.reversed().map(\.description).joined(separator: "\n"))
            return
        }
        let config = GitSigningConfiguration(runtime: runtime)
        if let y = args.firstIndex(of: "-Y"), y + 1 < args.count,
           ["verify", "find-principals", "match-principals", "check-novalidate"].contains(args[y + 1]) {
            try executeSigner(URL(fileURLWithPath: sshKeygen), arguments: args)
        }
        let signing = args.firstIndex(of: "-Y").flatMap { args.dropFirst($0 + 1).first } == "sign"
        if signing, try config.recoverIfAbandoned() {
            SigningHistory.record(.retryOriginal, requested: nil, active: nil, in: runtime)
            throw ServiceError("已撤下上次中断的 Git 签名配置，请重新执行本次 Git 操作。")
        }
        guard let request = Request(args) else {
            let fallback = try SSHFallback(profile: config.profile)
            if signing {
                guard fallback.legacy || fallback.settings.format == "ssh" else {
                    throw ServiceError("原签名格式为 \(fallback.settings.format)，请锁定 YubiKey 后重试。")
                }
                SigningHistory.record(.unsupportedRequest, requested: nil, active: nil, in: runtime)
            }
            let flags = args.prefix(while: { $0 != "--" })
            let keyIndex = flags.lastIndex(of: "-f").map { $0 + 1 }
            let managedIndex = keyIndex.flatMap { flags.indices.contains($0) && args[$0] == config.signingKey.path ? $0 : nil }
            try fallback.run(args, replaceKeyAt: signing ? managedIndex : nil)
        }
        let route = HardwareRoute(requested: PublicIdentity.fromFile(request.key), runtime: runtime)
        func record(_ reason: SigningReason) {
            SigningHistory.record(reason, requested: route.requested?.fingerprint, active: route.active?.fingerprint, in: runtime)
        }
        func useFallback(_ reason: SigningReason) throws -> Never {
            let fallback = try SSHFallback(profile: config.profile)
            guard fallback.legacy || fallback.settings.format == "ssh" else {
                record(.retryOriginal)
                throw ServiceError("本次 SSH 签名未完成。原签名格式为 \(fallback.settings.format)，请在接管撤下后重试。")
            }
            record(reason)
            do {
                let managedKey = URL(fileURLWithPath: request.key).standardizedFileURL == config.signingKey.standardizedFileURL
                try fallback.run(args, replaceKeyAt: managedKey ? request.keyIndex : nil)
            } catch { record(.fallbackUnavailable); throw error }
        }
        if let issue = route.issue { try useFallback(issue) }
        if let input = request.input {
            if FileManager.default.fileExists(atPath: input + ".sig") { try useFallback(.signatureExists) }
            guard let source = FileHandle(forReadingAtPath: input) else { try useFallback(.inputUnavailable) }
            if let signature = signWithHardware(request, source: source, runtime: runtime) {
                do { try publish(signature, nextTo: input) }
                catch { record(.outputFailed); throw error }
                record(.signed)
                return
            }
        } else {
            do {
                let source = try rewindableInput()
                if let signature = signWithHardware(request, source: source, runtime: runtime) {
                    try FileHandle.standardOutput.write(contentsOf: signature)
                    record(.signed)
                    return
                }
                try source.seek(toOffset: 0)
                guard dup2(source.fileDescriptor, STDIN_FILENO) >= 0 else { throw POSIXError(.EIO) }
            } catch {
                record(.outputFailed)
                throw error
            }
        }
        try useFallback(checkAgent(runtime, expected: route.requested) ?? .agentRefused)
    }
}
