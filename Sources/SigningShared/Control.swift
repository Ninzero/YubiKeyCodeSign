import Foundation

package struct ServiceError: LocalizedError {
    package let errorDescription: String?
    package init(_ message: String) { errorDescription = message }
}

package enum KeySlot: String, Codable, Sendable {
    case git = "9E"
    case login = "9A"
}

package enum SlotStatus: Codable, Equatable, Sendable {
    case checking
    case unpaired(Data)
    case paired(Data)
    case keyError(String)
    case failed(String)

    package var key: Data? {
        switch self {
        case .unpaired(let key), .paired(let key): key
        default: nil
        }
    }

    package var pairedKey: Data? {
        if case .paired(let key) = self { return key }
        return nil
    }

    package var fingerprint: String? { key.map(LoginSettings.fingerprint) }
    package var publicKey: String? { key.map { "ssh-ed25519 " + $0.base64EncodedString() } }
}

package struct Control: Codable, Sendable {
    package static let maxFrame = 8192 // Includes up to 16 hostnames and JSON framing.
    package enum Operation: String, Codable, Sendable {
        case pair, unlock, lock, refresh, enableGit, disableGit
        case configureLogin, pairKey, refreshKey, setLoginHosts
    }
    package let op: Operation
    package let token: String
    package let sealedPIN: Data?
    package let loginSettings: LoginSettings?
    package let slot: KeySlot?
    package let fingerprint: String?
    package let loginHostEdit: LoginHostEdit?

    package init(_ op: Operation, token: String, sealedPIN: Data? = nil,
                 loginSettings: LoginSettings? = nil, slot: KeySlot? = nil, fingerprint: String? = nil,
                 loginHostEdit: LoginHostEdit? = nil) {
        self.op = op
        self.token = token
        self.sealedPIN = sealedPIN
        self.loginSettings = loginSettings
        self.slot = slot
        self.fingerprint = fingerprint
        self.loginHostEdit = loginHostEdit
    }
}

package struct ServiceStatus: Codable, Equatable {
    package let state: String
    package let token: String
    package let message: String
    package let paired: Bool
    package let serial: UInt?
    package let certificate: String?
    package let sealingKey: Data?
    package let prompt: Bool
    package let git: SlotStatus?
    package var gitError: String?
    package let ssh: SlotStatus?
    package let login: LoginStatus?

    package subscript(slot: KeySlot) -> SlotStatus? { slot == .git ? git : ssh }

    package init(_ state: String, token: String = "", message: String, paired: Bool = false,
                 serial: UInt? = nil, certificate: String? = nil, sealingKey: Data? = nil, prompt: Bool = false,
                 git: SlotStatus? = nil, gitError: String? = nil, ssh: SlotStatus? = nil, login: LoginStatus? = nil) {
        self.state = state
        self.token = token
        self.message = message
        self.paired = paired
        self.serial = serial
        self.certificate = certificate
        self.sealingKey = sealingKey
        self.prompt = prompt
        self.git = git
        self.gitError = gitError
        self.ssh = ssh
        self.login = login
    }
}
