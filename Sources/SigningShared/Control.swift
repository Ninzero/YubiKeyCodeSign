import Foundation

package struct ServiceError: LocalizedError {
    package let errorDescription: String?
    package init(_ message: String) { errorDescription = message }
}

package enum SlotStatus: Codable, Equatable, Sendable {
    case checking, unbound, needsPIN, paused
    case paired(Data)
    case keyError(String)
    case failed(String)

    package var pairedKey: Data? {
        if case .paired(let key) = self { return key }
        return nil
    }
}

/// The shared PIN Once grant is independent of either key's current availability.
package enum PINAuthorization: String, Codable, Sendable {
    case idle, authorizing, authorized
}

/// Only running uses stop on revocation. Only waiting uses start after verification.
package struct PINOnceUses {
    package private(set) var running: [KeyPurpose] = []
    package private(set) var waiting: [KeyPurpose] = []
    private var paused: [KeyPurpose] = []

    package init(bindings: KeyBindings, git: SlotStatus?, ssh: SlotStatus?) {
        for purpose in KeyPurpose.allCases where bindings[purpose]?.pin == .once {
            switch purpose == .git ? git : ssh {
            case .paired: running.append(purpose)
            case .needsPIN: waiting.append(purpose)
            case .paused: paused.append(purpose)
            default: break
            }
        }
    }

    package func verificationTarget(requested: Bool) -> KeyPurpose? {
        waiting.first ?? (requested ? paused.first : nil)
    }
}

package struct UserInteraction: Codable, Equatable, Sendable {
    /// The same status frame carries the device serial and the bindings for these purposes.
    package enum Operation: Codable, Equatable, Sendable {
        case authorize([KeyPurpose])
        case gitSign
        case sshLogin(String)
        case saveLoginHosts(LoginHostScope)
    }

    package let id: UUID
    package let operation: Operation
    /// An ephemeral sealing key is present only for a PIN prompt.
    package let sealingKey: Data?

    package init(_ operation: Operation, sealingKey: Data? = nil) {
        id = UUID()
        self.operation = operation
        self.sealingKey = sealingKey
    }

    package var targets: [KeyPurpose] {
        switch operation {
        case .authorize(let purposes): purposes
        case .gitSign: [.git]
        case .sshLogin, .saveLoginHosts: [.login]
        }
    }

    /// A connection grant is shared even if only one purpose is currently enabled.
    package var purpose: KeyPurpose? {
        if case .authorize = operation { return nil }
        return targets.first
    }
}

package struct GitSettings: Codable, Equatable, Sendable {
    package var enabled: Bool
    package var allowLocked: Bool

    package init(enabled: Bool = false, allowLocked: Bool = true) {
        self.enabled = enabled
        self.allowLocked = allowLocked
    }
}

package struct Control: Codable, Sendable {
    package static let maxFrame = 8192 // Includes up to 16 hostnames and JSON framing.
    package enum Operation: String, Codable, Sendable {
        case pair, pause, resume, refresh, configureGit, configureLogin
        case refreshKey, setLoginHosts, setGitApps, scanSlots, bind
        case authorize, revokePIN, providePIN, cancelInteraction
    }
    package let op: Operation
    package let token: String
    package let sealedPIN: Data?
    package let gitSettings: GitSettings?
    package let loginSettings: LoginSettings?
    package let purpose: KeyPurpose?
    package let loginHostEdit: LoginHostEdit?
    package let gitAppEdit: GitAppEdit?
    package let bindings: KeyBindings?
    package let requestID: UUID?

    package init(_ op: Operation, token: String, sealedPIN: Data? = nil,
                 gitSettings: GitSettings? = nil, loginSettings: LoginSettings? = nil, purpose: KeyPurpose? = nil,
                 loginHostEdit: LoginHostEdit? = nil, gitAppEdit: GitAppEdit? = nil,
                 bindings: KeyBindings? = nil, requestID: UUID? = nil) {
        self.op = op
        self.token = token
        self.sealedPIN = sealedPIN
        self.gitSettings = gitSettings
        self.loginSettings = loginSettings
        self.purpose = purpose
        self.loginHostEdit = loginHostEdit
        self.gitAppEdit = gitAppEdit
        self.bindings = bindings
        self.requestID = requestID
    }
}

package struct ServiceStatus: Codable, Equatable, Sendable {
    package let state: String
    package let token: String
    package let message: String
    package let paired: Bool
    package let deviceType: String?
    package let serial: UInt?
    package let certificate: String?
    package let git: SlotStatus?
    package var gitError: String?
    package let gitApps: GitAppStatus?
    package let ssh: SlotStatus?
    package let login: LoginStatus?
    package let bindings: KeyBindings
    package let slots: [SlotInfo]
    package let scanning: Bool
    package let inventoryID: UUID?
    package let bindingError: String?
    package let savingBindings: Bool
    package let consoleUnlocked: Bool
    package let pinAuthorization: PINAuthorization
    package let interaction: UserInteraction?

    package subscript(_ purpose: KeyPurpose) -> SlotStatus? { purpose == .git ? git : ssh }

    package init(_ state: String, token: String = "", message: String, paired: Bool = false,
                 deviceType: String? = nil, serial: UInt? = nil, certificate: String? = nil,
                 git: SlotStatus? = nil, gitError: String? = nil, gitApps: GitAppStatus? = nil,
                 ssh: SlotStatus? = nil, login: LoginStatus? = nil, bindings: KeyBindings = .init(),
                 slots: [SlotInfo] = [], scanning: Bool = false, inventoryID: UUID? = nil,
                 bindingError: String? = nil, savingBindings: Bool = false, consoleUnlocked: Bool = true,
                 pinAuthorization: PINAuthorization = .idle, interaction: UserInteraction? = nil) {
        self.state = state
        self.token = token
        self.message = message
        self.paired = paired
        self.deviceType = deviceType
        self.serial = serial
        self.certificate = certificate
        self.git = git
        self.gitError = gitError
        self.gitApps = gitApps
        self.ssh = ssh
        self.login = login
        self.bindings = bindings
        self.slots = slots
        self.scanning = scanning
        self.inventoryID = inventoryID
        self.bindingError = bindingError
        self.savingBindings = savingBindings
        self.consoleUnlocked = consoleUnlocked
        self.pinAuthorization = pinAuthorization
        self.interaction = interaction
    }
}
