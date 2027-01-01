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
    private enum Format: Int, CaseIterable {
        case pinned = 1, listed = 2, scoped = 3

        var prefix: String { "# YubiKeyCodeSign SSH v\(rawValue) " }
    }

    private static let invalid = ServiceError("无法验证服务器白名单，请重新核对并保存。")

    private static func payload(_ hosts: LoginHostList, format: Format) -> String {
        guard format == .scoped else { return hosts.text }
        // A space cannot occur in a host name. Even an empty list signs the scope.
        return "scope \(hosts.scope.rawValue)" + (hosts.text.isEmpty ? "" : "\n" + hosts.text)
    }

    private static func message(_ text: String, format: Format) -> Data {
        // Fixed-size, domain-separated input. Never sign a control frame or
        // user-provided bytes directly, even when editing the first entry.
        Data("YubiKeyCodeSign SSH server allowlist v\(format.rawValue)\0".utf8) + Data(SHA256.hash(data: Data(text.utf8)))
    }

    private static func verify(_ signature: Data, message: Data, key: Data) throws {
        // The allowlist uses one fixed scheme per key, independent of any
        // signature flags that SSH clients negotiate for login requests.
        guard let identity = SSHKey(blob: key),
              SSHSignature.verify(signature, message: message, key: identity,
                                  scheme: identity.algorithm.defaultScheme) else { throw invalid }
    }

    private static func encode(_ hosts: LoginHostList, format: Format, key: Data, signature: Data) throws -> Data {
        let text = payload(hosts, format: format)
        try verify(signature, message: message(text, format: format), key: key)
        let entries = text.split(separator: "\n").map { "# \($0)" }
        let header = ([format.prefix + signature.base64EncodedString()] + entries).joined(separator: "\n")
        let config = try hosts.snippet(fingerprint: LoginSettings.fingerprint(key))
        return Data((header + "\n\n" + config).utf8)
    }

    enum Loaded: Equatable {
        case active(LoginHostList, needsConfigUpdate: Bool = false)
        case pendingConfirmation(LoginHostList)
    }

    static func load(from file: URL, key: Data, previousKey: Data? = nil) throws -> Loaded {
        do { return try verifiedFile(file, key: key) }
        catch {
            // Carry forward verified names as a draft. No access, including
            // the all-hosts scope, can be inherited by a replacement key.
            guard let previousKey, previousKey != key,
                  let old = try? verifiedFile(file, key: previousKey) else { throw error }
            switch old {
            case .active(let list, _), .pendingConfirmation(let list):
                return .pendingConfirmation(try LoginHostList(list.text))
            }
        }
    }

    private static func verifiedFile(_ file: URL, key: Data) throws -> Loaded {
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
        guard let first = lines.first, let format = Format.allCases.first(where: { first.hasPrefix($0.prefix) }),
              lines.dropFirst().allSatisfy({ $0.hasPrefix("# ") }),
              let signature = Data(base64Encoded: String(first.dropFirst(format.prefix.count))) else { throw invalid }
        let entries = lines.dropFirst().map { $0.dropFirst(2) }
        let hosts: LoginHostList
        switch format {
        case .pinned:
            // A signed v1 list is a draft, never permission to drop its pins silently.
            // Discard the old SSH directives and collapse key rotations to one name.
            try verify(signature, message: message(entries.joined(separator: "\n"), format: format), key: key)
            let names = try entries.map { entry in
                let fields = entry.split(separator: " ")
                guard fields.count == 2, LoginSettings.validFingerprint(String(fields[1])) else { throw invalid }
                return String(fields[0])
            }
            return .pendingConfirmation(try LoginHostList(Set(names).sorted().joined(separator: "\n")))
        case .listed:
            guard let list = try? LoginHostList(entries.joined(separator: "\n")) else { throw invalid }
            hosts = list
        case .scoped:
            guard let first = entries.first, first.hasPrefix("scope "),
                  let scope = LoginHostScope(rawValue: String(first.dropFirst("scope ".count))),
                  let list = try? LoginHostList(entries.dropFirst().joined(separator: "\n"), scope: scope)
            else { throw invalid }
            hosts = list
        }
        let expected = try encode(hosts, format: format, key: key, signature: signature)
        if data == expected { return .active(hosts) }
        guard format == .listed else { throw invalid }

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
        let hosts = try LoginHostList(edit.text, scope: edit.scope)
        let signature = try await sign(message(payload(hosts, format: .scoped), format: .scoped))
        let data = try encode(hosts, format: .scoped, key: key, signature: signature)
        // The reader may have been busy or the user may have locked the key
        // during an APDU. Recheck at the commit point without an intervening await.
        guard try authorize() == edit.session else { throw CancellationError() }
        try data.write(to: file, options: .atomic)
    }
}
