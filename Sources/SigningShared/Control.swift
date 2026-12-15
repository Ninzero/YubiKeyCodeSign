import Foundation

package struct ServiceError: LocalizedError {
    package let errorDescription: String?
    package init(_ message: String) { errorDescription = message }
}

package struct Control: Codable, Sendable {
    package static let maxFrame = 8192 // Includes up to 16 hostnames and JSON framing.
    package enum Operation: String, Codable, Sendable {
        case pair, unlock, lock, refresh, enableGit, disableGit
        case configureLogin, pairLogin, refreshLogin, setLoginHosts
    }
    package let op: Operation
    package let token: String
    package let sealedPIN: Data?
    package let loginSettings: LoginSettings?
    package let loginFingerprint: String?
    package let loginHostEdit: LoginHostEdit?

    package init(_ op: Operation, token: String, sealedPIN: Data? = nil,
                 loginSettings: LoginSettings? = nil, loginFingerprint: String? = nil,
                 loginHostEdit: LoginHostEdit? = nil) {
        self.op = op
        self.token = token
        self.sealedPIN = sealedPIN
        self.loginSettings = loginSettings
        self.loginFingerprint = loginFingerprint
        self.loginHostEdit = loginHostEdit
    }
}

package struct ServiceStatus: Codable, Equatable {
    package let state: String
    package let token: String
    package let message: String
    package let paired: Bool
    package let serial: UInt?
    package let fingerprint: String?
    package let sealingKey: Data?
    package let prompt: Bool
    package let gitActive: Bool
    package var gitError: String?
    package let login: LoginStatus?

    package init(_ state: String, token: String = "", message: String, paired: Bool = false,
                 serial: UInt? = nil, fingerprint: String? = nil, sealingKey: Data? = nil, prompt: Bool = false,
                 gitActive: Bool = false, gitError: String? = nil, login: LoginStatus? = nil) {
        self.state = state
        self.token = token
        self.message = message
        self.paired = paired
        self.serial = serial
        self.fingerprint = fingerprint
        self.sealingKey = sealingKey
        self.prompt = prompt
        self.gitActive = gitActive
        self.gitError = gitError
        self.login = login
    }
}
