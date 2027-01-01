import CryptoKit
import Foundation

// Preferences contain switches only. A preferences update must never authorize a server.
package struct LoginSettings: Codable, Equatable, Sendable {
    package var enabled = false
    package var allowLocked = false

    package init() {}

    package static func fingerprint(_ blob: Data) -> String {
        "SHA256:" + Data(SHA256.hash(data: blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    package static func validFingerprint(_ value: String) -> Bool {
        guard value.hasPrefix("SHA256:"), value.utf8.count == 50,
              let data = Data(base64Encoded: String(value.dropFirst(7)) + "="), data.count == 32 else { return false }
        return "SHA256:" + data.base64EncodedString().dropLast() == value
    }
}

/// This choice is part of the signed host policy, never a LoginSettings preference.
package enum LoginHostScope: String, Codable, Sendable {
    case listed, all
}

package struct LoginHostEdit: Codable, Equatable, Sendable {
    package let session: UUID
    package var text: String
    package var scope: LoginHostScope

    package init(session: UUID, text: String, scope: LoginHostScope = .listed) {
        self.session = session
        self.text = text
        self.scope = scope
    }
}

package struct LoginEvent: Codable, Equatable, Sendable {
    package let time: Date
    package let outcome: SigningOutcome
    // A probe has no username and the all-hosts route has no alias.
    package let target: String
    // Older records and rejected probes have no signing key fingerprint.
    package let fingerprint: String?
    package let hostFingerprint: String?
}

package struct LoginStatus: Codable, Equatable, Sendable {
    package enum Phase: Codable, Equatable, Sendable {
        case confirmHosts, noHosts
        case ready(hostCount: Int)
        case readyAll
        case paused
        case failed(String)
    }

    package var phase: Phase = .noHosts
    package var ready: Bool {
        switch phase {
        case .ready, .readyAll: true
        default: false
        }
    }
    package var editor: LoginHostEdit?
    package var needsConfigUpdate = false
    package var savingHosts = false
    package var hostSaveError: String?
    package var recent: [LoginEvent] = []

    package init() {}
}

/// Exact original SSH names, before OpenSSH applies HostName or Port.
/// Never substitute untrusted ssh arguments into Match exec's shell command.
package struct LoginHostList: Equatable, Sendable {
    package static let include = #"Include "~/Library/Application Support/YubiKeyCodeSign/ssh-login.conf""#
    package static let limit = 16

    package struct Route: Equatable, Sendable {
        // Only the signed all-hosts scope can generate a wildcard.
        package let host: String?
        package var pattern: String { host ?? "*" }

        package var id: String {
            let material = "YubiKeyCodeSign SSH host v2\n" + pattern
            return SHA256.hash(data: Data(material.utf8)).prefix(12).map { String(format: "%02x", $0) }.joined()
        }

        package static func validID(_ value: String) -> Bool {
            value.utf8.count == 24 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
        }
    }

    package let scope: LoginHostScope
    package let text: String
    package let routes: [Route]

    package init(_ text: String, scope: LoginHostScope = .listed) throws {
        var hosts = Set<String>()
        for (index, line) in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
            let name = line.trimmingCharacters(in: .whitespaces)
            if name.isEmpty { continue }
            guard name.utf8.count <= 255, !name.lowercased().hasPrefix("sha256:"),
                  name.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "._-:".contains($0)) }),
                  name.contains(where: { $0.isLetter || $0.isNumber }) else {
                throw ServiceError("第 \(index + 1) 行只需填写一个域名或 SSH 别名，例如 github.com。")
            }
            guard hosts.insert(name.lowercased()).inserted else {
                throw ServiceError("第 \(index + 1) 行的主机名重复。")
            }
            guard hosts.count <= Self.limit else { throw ServiceError("最多可保存 \(Self.limit) 个主机名。") }
        }
        let names = hosts.sorted()
        self.scope = scope
        self.text = names.joined(separator: "\n")
        routes = scope == .all ? [Route(host: nil)] : names.map { Route(host: $0) }
    }

    package func snippet(fingerprint: String) throws -> String {
        guard LoginSettings.validFingerprint(fingerprint) else { throw ServiceError("无效的登录密钥指纹。") }
        let helper = "/Applications/YubiKeyCodeSign.app/Contents/MacOS/yksign-agent"
        let path = "/private/tmp/io.ninzero.YubiKeyCodeSign.%i"
        return routes.map { route in
            """
            Match originalhost \(route.pattern) exec "test -x \(helper) && exec \(helper) --login-ready \(fingerprint) \(route.id)"
                IdentityAgent \(path)/login-\(route.id).sock
                IdentityFile \(path)/login.pub
                IdentitiesOnly yes
                AddKeysToAgent no
                ForwardAgent no
                PreferredAuthentications publickey
            Match all

            """
        }.joined()
    }
}
