import Foundation

package struct ServiceError: LocalizedError {
    package let errorDescription: String?
    package init(_ message: String) { errorDescription = message }
}

package enum SlotStatus: Codable, Equatable, Sendable {
    case checking, unbound, needsPIN
    case paired(Data)
    case keyError(String)
    case failed(String)

    package var pairedKey: Data? {
        if case .paired(let key) = self { return key }
        return nil
    }
}

package struct UserInteraction: Codable, Equatable, Sendable {
    package let id: UUID
    package let purpose: KeyPurpose?
    package let title: String
    package let detail: String
    /// An ephemeral sealing key is present only for a PIN prompt.
    package let sealingKey: Data?

    package init(id: UUID = UUID(), purpose: KeyPurpose?, title: String, detail: String, sealingKey: Data? = nil) {
        self.id = id
        self.purpose = purpose
        self.title = title
        self.detail = detail
        self.sealingKey = sealingKey
    }
}

package struct Control: Codable, Sendable {
    package static let maxFrame = 8192 // Includes up to 16 hostnames and JSON framing.
    package enum Operation: String, Codable, Sendable {
        case pair, lock, resume, refresh, enableGit, disableGit
        case configureLogin, refreshKey, setLoginHosts, scanSlots, bind
        case authorize, providePIN, cancelInteraction
    }
    package let op: Operation
    package let token: String
    package let sealedPIN: Data?
    package let loginSettings: LoginSettings?
    package let purpose: KeyPurpose?
    package let loginHostEdit: LoginHostEdit?
    package let bindings: KeyBindings?
    package let requestID: UUID?

    package init(_ op: Operation, token: String, sealedPIN: Data? = nil,
                 loginSettings: LoginSettings? = nil, purpose: KeyPurpose? = nil,
                 loginHostEdit: LoginHostEdit? = nil, bindings: KeyBindings? = nil, requestID: UUID? = nil) {
        self.op = op
        self.token = token
        self.sealedPIN = sealedPIN
        self.loginSettings = loginSettings
        self.purpose = purpose
        self.loginHostEdit = loginHostEdit
        self.bindings = bindings
        self.requestID = requestID
    }
}

package struct ServiceStatus: Codable, Equatable, Sendable {
    package let state: String
    package let token: String
    package let message: String
    package let paired: Bool
    package let serial: UInt?
    package let certificate: String?
    package let git: SlotStatus?
    package var gitError: String?
    package let ssh: SlotStatus?
    package let login: LoginStatus?
    package let bindings: KeyBindings
    package let slots: [SlotInfo]
    package let scanning: Bool
    package let inventoryID: UUID?
    package let bindingError: String?
    package let savingBindings: Bool
    package let consoleUnlocked: Bool
    package let interaction: UserInteraction?

    package subscript(_ purpose: KeyPurpose) -> SlotStatus? { purpose == .git ? git : ssh }

    package init(_ state: String, token: String = "", message: String, paired: Bool = false,
                 serial: UInt? = nil, certificate: String? = nil, git: SlotStatus? = nil, gitError: String? = nil,
                 ssh: SlotStatus? = nil, login: LoginStatus? = nil, bindings: KeyBindings = .init(),
                 slots: [SlotInfo] = [], scanning: Bool = false, inventoryID: UUID? = nil,
                 bindingError: String? = nil, savingBindings: Bool = false, consoleUnlocked: Bool = true,
                 interaction: UserInteraction? = nil) {
        self.state = state
        self.token = token
        self.message = message
        self.paired = paired
        self.serial = serial
        self.certificate = certificate
        self.git = git
        self.gitError = gitError
        self.ssh = ssh
        self.login = login
        self.bindings = bindings
        self.slots = slots
        self.scanning = scanning
        self.inventoryID = inventoryID
        self.bindingError = bindingError
        self.savingBindings = savingBindings
        self.consoleUnlocked = consoleUnlocked
        self.interaction = interaction
    }
}
