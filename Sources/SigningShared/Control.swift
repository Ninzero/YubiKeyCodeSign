import Foundation

package struct ServiceError: LocalizedError {
    package let errorDescription: String?
    package init(_ message: String) { errorDescription = message }
}

package struct Control: Codable, Sendable {
    package enum Operation: String, Codable, Sendable { case pair, unlock, lock, refresh, enableGit, disableGit }
    package let op: Operation
    package let token: String
    package let sealedPIN: Data?

    package init(_ op: Operation, token: String, sealedPIN: Data? = nil) {
        self.op = op
        self.token = token
        self.sealedPIN = sealedPIN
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
    package let gitError: String?

    package init(_ state: String, token: String = "", message: String, paired: Bool = false,
                 serial: UInt? = nil, fingerprint: String? = nil, sealingKey: Data? = nil, prompt: Bool = false,
                 gitError: String? = nil) {
        self.state = state
        self.token = token
        self.message = message
        self.paired = paired
        self.serial = serial
        self.fingerprint = fingerprint
        self.sealingKey = sealingKey
        self.prompt = prompt
        self.gitError = gitError
    }
}
