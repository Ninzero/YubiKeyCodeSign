import CryptoKit
import Darwin
import Foundation
import SigningShared

/// A grant lives only until the next lock, detach, reconfiguration or re-pair.
/// Continuing login while the screen is locked never extends an editing grant.
struct LoginHostAccess {
    private var session: UUID?

    mutating func update(unlocked: Bool, paired: Bool, consoleUnlocked: Bool) -> UUID? {
        if !unlocked || !paired || !consoleUnlocked { session = nil }
        else if session == nil { session = UUID() }
        return session
    }
}

/// The single app-owned Include contains the canonical list as comments and
/// the derived OpenSSH rules. Only the service's explicit save operation can
/// produce a new signed list. No unsigned preference can authorize a login.
enum LoginHostFile {
    private static let prefix = "# YubiKeyCodeSign SSH v2 "
    private static let legacyPrefix = "# YubiKeyCodeSign SSH v1 "
    private static let invalid = ServiceError("无法验证服务器白名单，请重新核对并保存。")

    private static func message(_ text: String, version: Int = 2) -> Data {
        // Fixed-size, domain-separated input. Never sign a control frame or
        // user-provided bytes directly, even when editing the first entry.
        Data("YubiKeyCodeSign SSH server allowlist v\(version)\0".utf8) + Data(SHA256.hash(data: Data(text.utf8)))
    }

    private static func verify(_ signature: Data, message: Data, key: Data) throws {
        // The allowlist uses one fixed scheme per key, independent of any
        // signature flags that SSH clients negotiate for login requests.
        guard let identity = SSHKey(blob: key),
              SSHSignature.verify(signature, message: message, key: identity,
                                  scheme: identity.algorithm.defaultScheme) else { throw invalid }
    }

    private static func encode(_ hosts: LoginHostList, key: Data, signature: Data) throws -> Data {
        try verify(signature, message: message(hosts.text), key: key)
        let entries = hosts.text.split(separator: "\n").map { "# \($0)" }
        let header = ([prefix + signature.base64EncodedString()] + entries).joined(separator: "\n")
        let config = try hosts.snippet(fingerprint: LoginSettings.fingerprint(key))
        return Data((header + "\n\n" + config).utf8)
    }

    enum Loaded: Equatable {
        case active(LoginHostList, needsConfigUpdate: Bool = false)
        case pendingConfirmation(LoginHostList)
    }

    static func load(from file: URL, key: Data) throws -> Loaded {
        let fd = open(file.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        if fd == -1 && errno == ENOENT { return .active(try LoginHostList("")) }
        guard fd >= 0 else { throw invalid }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == getuid(), info.st_mode & S_IFMT == S_IFREG,
              info.st_mode & 0o022 == 0, info.st_size <= 32_768,
              let data = try handle.read(upToCount: 32_769), data.count == info.st_size,
              let content = String(data: data, encoding: .utf8), let end = content.range(of: "\n\n") else { throw invalid }
        let lines = content[..<end.lowerBound].split(separator: "\n")
        guard let first = lines.first, first.hasPrefix(prefix) || first.hasPrefix(legacyPrefix),
              lines.dropFirst().allSatisfy({ $0.hasPrefix("# ") }),
              let signature = Data(base64Encoded: String(first.dropFirst(prefix.count))) else { throw invalid }
        let entries = lines.dropFirst().map { $0.dropFirst(2) }
        let text = entries.joined(separator: "\n")
        if first.hasPrefix(legacyPrefix) {
            // A signed v1 list is a draft, never permission to drop its pins silently.
            // Discard the old SSH directives and collapse key rotations to one name.
            try verify(signature, message: message(text, version: 1), key: key)
            let names = try entries.map { entry in
                let fields = entry.split(separator: " ")
                guard fields.count == 2, LoginSettings.validFingerprint(String(fields[1])) else { throw invalid }
                return String(fields[0])
            }
            return .pendingConfirmation(try LoginHostList(Set(names).sorted().joined(separator: "\n")))
        }
        guard let hosts = try? LoginHostList(text) else { throw invalid }
        let expected = try encode(hosts, key: key, signature: signature)
        if data == expected { return .active(hosts) }

        // Both v2 templates sign the same host list. Reconstruct the old rules
        // from verified names, never by normalizing the file being checked.
        let previous = String(decoding: expected, as: UTF8.self)
            .replacingOccurrences(of: "\n    PreferredAuthentications publickey\n", with: "\n    BatchMode yes\n")
        guard data.elementsEqual(previous.utf8) else { throw invalid }
        return .active(hosts, needsConfigUpdate: true)
    }

    @MainActor static func save(_ edit: LoginHostEdit, to file: URL, key: Data,
                                authorize: () throws -> UUID?, sign: (Data) async throws -> Data) async throws {
        guard try authorize() == edit.session else { throw CancellationError() }
        let hosts = try LoginHostList(edit.text)
        let signature = try await sign(message(hosts.text))
        let data = try encode(hosts, key: key, signature: signature)
        // The reader may have been busy or the user may have locked the key
        // during an APDU. Recheck at the commit point without an intervening await.
        guard try authorize() == edit.session else { throw CancellationError() }
        try data.write(to: file, options: .atomic)
    }
}
