import Darwin
import Foundation
import SigningShared
import YubiKit

/// Keep old paired-device.json records valid. Replacing either key or
/// the device requires a fresh 9A confirmation.
struct LoginPairing: Codable, Equatable {
    let device: PairedDevice
    let key: Data

    func confirm(_ fingerprint: String?, in file: URL) throws -> Bool {
        guard let fingerprint else {
            guard let data = try? Data(contentsOf: file) else { return false }
            return (try? JSONDecoder().decode(Self.self, from: data)) == self
        }
        guard fingerprint == LoginSettings.fingerprint(key) else { throw ServiceError("9A 公钥已更改，请重新核对。") }
        try JSONEncoder().encode(self).write(to: file, options: .atomic)
        return true
    }
}

@MainActor
final class SigningService {
    private let parent: pid_t
    private let trust: DeviceTrust
    private let runtime: URL
    private let pairFile: URL
    private let instanceLock: Int32
    private let git = GitSigningConfiguration()
    private let executable: URL
    private var gitEnabled: Bool
    private var gitError: String?
    private let usb = USBMonitor.shared
    private var pair: PairedDevice?
    private var token = UUID().uuidString
    private var identity: CardIdentity?
    private var vault: PINVault?
    private var ciphertext: Data?
    private var server: SSHAgentServer?
    private let login: LoginAgent
    private var loginSettings = LoginSettings()
    private var loginStatus = LoginStatus()
    private var loginAccess = LoginHostAccess()
    private var loginHostText = ""
    private var loginHostFile: URL { pairFile.deletingLastPathComponent().appendingPathComponent("ssh-login.conf") }
    private var loginRevision = UUID()
    private var loginCheck: Task<Void, Never>?
    private var nextScan = ContinuousClock.now
    private var previousDevices: [UInt64: UInt] = [:]
    private var suppressPrompt: UInt64?
    private var pinMessage = "待解锁"
    private var lastStatus: ServiceStatus?
    private let hardware = CardAccessQueue()

    init(parent: pid_t, trust: DeviceTrust, executable: URL, gitEnabled: Bool) throws {
        self.parent = parent
        self.trust = trust
        self.executable = executable
        self.gitEnabled = gitEnabled
        runtime = SigningHistory.runtime
        pairFile = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/YubiKeyCodeSign/paired-device.json")
        if let data = try? Data(contentsOf: pairFile) { pair = try? JSONDecoder().decode(PairedDevice.self, from: data) }
        guard let fd = try git.acquireServiceLock() else { throw ServiceError("另一个 YubiKeyCodeSign 实例正在运行。") }
        instanceLock = fd
        login = LoginAgent(runtime: runtime)
        unlink(runtime.appendingPathComponent("agent.sock").path)
        unlink(runtime.appendingPathComponent("active.pub").path)
        updateGit()
        usb.onRemoval = { [weak self] in
            self?.revoke()
            self?.status("absent", "等待插入")
        }
    }

    deinit { close(instanceLock) }

    static func emit(_ event: ServiceStatus) {
        guard var frame = try? JSONEncoder().encode(event) else { return }
        frame.append(10)
        try? FileHandle.standardOutput.write(contentsOf: frame)
    }

    private func status(_ state: String, _ message: String, prompt: Bool = false) {
        let event = ServiceStatus(state, token: token, message: message, paired: pair != nil,
                                  serial: identity?.pairing.serial, fingerprint: identity?.fingerprint,
                                  sealingKey: state == "pin" ? vault?.publicRepresentation : nil, prompt: prompt,
                                  gitActive: gitEnabled && server != nil && gitError == nil,
                                  gitError: gitError, login: currentLoginStatus)
        guard event != lastStatus else { return }
        lastStatus = event
        Self.emit(event)
    }

    private func editSession(consoleUnlocked: Bool) -> UUID? {
        let unlocked = server != nil && vault != nil && ciphertext != nil && usb.present
        let paired = loginSettings.enabled && identity != nil && identity?.pairing == pair
            && loginStatus.paired && loginStatus.key != nil
        return loginAccess.update(unlocked: unlocked, paired: paired, consoleUnlocked: consoleUnlocked)
    }

    private var currentLoginStatus: LoginStatus? {
        guard loginSettings.enabled else { return nil }
        var status = loginStatus
        let unlocked = USBMonitor.consoleUnlocked
        if let session = editSession(consoleUnlocked: unlocked) {
            status.editor = LoginHostEdit(session: session, text: loginHostText)
        }
        if status.ready && !loginSettings.allowLocked && !unlocked {
            status.phase = .paused
        }
        return status
    }

    private func updateStatus() {
        if let lastStatus { status(lastStatus.state, lastStatus.message) }
    }

    private func requireAttachment(_ expected: String, login revision: UUID? = nil, editing session: UUID? = nil) throws {
        guard expected == token, getppid() == parent, usb.present, !Task.isCancelled else {
            throw ServiceError("本次连接已结束。")
        }
        if let revision {
            guard revision == loginRevision, loginSettings.enabled,
                  loginSettings.allowLocked || USBMonitor.consoleUnlocked else { throw CancellationError() }
        }
        if let session {
            guard session == editSession(consoleUnlocked: USBMonitor.consoleUnlocked) else { throw CancellationError() }
        }
    }

    private func updateGit() {
        do {
            if gitEnabled, server != nil {
                let bin = executable.deletingLastPathComponent()
                try git.activate(helper: bin.appendingPathComponent("git-ssh-sign"),
                                 include: bin.deletingLastPathComponent().appendingPathComponent("Resources/git-signing.inc"),
                                 holding: instanceLock)
            } else {
                try git.withdraw(holding: instanceLock)
            }
            gitError = nil
        } catch { gitError = error.localizedDescription }
    }

    private func endAuthorization() {
        token = UUID().uuidString
        resetLogin()
        ciphertext = nil
        vault = nil
        server?.stop()
        server = nil
        updateGit()
        unlink(runtime.appendingPathComponent("active.pub").path)
    }

    func revoke() {
        endAuthorization()
        usb.clear()
        identity = nil
        nextScan = .now
    }

    private func withCard<T>(token expected: String, serial: UInt?, login revision: UUID? = nil,
                             editing session: UUID? = nil,
                             until deadline: ContinuousClock.Instant = .now.advanced(by: CardConnection.acquisitionTimeout),
                             _ operation: @MainActor (PIVCard) async throws -> T) async throws -> T {
        try await PIVCard.withCard(trust: trust, serial: serial, expected: identity, until: deadline,
                                   checkAttachment: { try self.requireAttachment(expected, login: revision, editing: session) },
                                   perform: operation)
    }

    private func requestPIN() throws {
        if vault == nil { vault = try PINVault() }
        let prompt = suppressPrompt != usb.entry && USBMonitor.consoleUnlocked
        if prompt { suppressPrompt = usb.entry }
        status("pin", pinMessage, prompt: prompt)
    }

    private func fail(_ error: Error, manual: Bool = false) {
        if manual { suppressPrompt = usb.entry }
        let message = Self.display(error)
        let keyFailure = (error as? SlotError)?.slot == .cardAuth
        pinMessage = manual && !keyFailure ? message : "待解锁"
        revoke()
        status(keyFailure ? "keyUnavailable" : "unavailable", message)
        if !manual { nextScan = .now.advanced(by: .seconds(4)) }
    }

    static func display(_ error: Error) -> String {
        if let e = error as? SlotError { return e.localizedDescription }
        if let e = error as? ServiceError { return e.localizedDescription }
        if let e = error as? PINVault.Rejected { return e.localizedDescription }
        if let e = error as? ReaderNotReady { return e.localizedDescription }
        if let e = error as? PIVSessionError, let sw = e.responseStatus {
            if sw.status == .referencedDataNotFound { return "智能卡未找到所需数据。" }
            return String(format: "智能卡返回 %04X。", sw.rawStatus)
        }
        return "无法完成智能卡操作（\(type(of: error))）。"
    }

    func scan() async {
        guard getppid() == parent else { revoke(); exit(0) }
        do {
            let devices = try USBMonitor.devices()
            if let entry = usb.entry, devices[entry] == nil || !usb.present { revoke() }
            if previousDevices != devices {
                nextScan = .now
                previousDevices = devices
                if let suppressed = suppressPrompt, devices[suppressed] == nil {
                    suppressPrompt = nil
                    pinMessage = "待解锁"
                }
            }
            if let identity {
                if server == nil, identity.pairing == pair { try requestPIN() }
                else if loginStatus.paired { updateStatus() }
                return
            }
            guard !devices.isEmpty else { status("absent", "等待插入"); return }
            guard let entry = USBMonitor.choose(in: devices, pairedSerial: pair?.serial) else {
                status("unavailable", "请暂时只插入要使用的 YubiKey，以确定 USB 连接。")
                return
            }
            guard ContinuousClock.now >= nextScan, hardware.tryAcquire() else { return }
            defer { hardware.release() }
            try usb.watch(entry)
            let expected = token
            let serial = devices[entry].flatMap { $0 == 0 ? nil : $0 } ?? (devices.count > 1 ? pair?.serial : nil)
            let found: CardIdentity
            do {
                found = try await withCard(token: expected, serial: serial) { $0.identity }
                try requireAttachment(expected)
            } catch {
                if expected == token { fail(error) }
                return
            }
            identity = found
            if found.pairing == pair { try requestPIN() }
            else { status("candidate", "9E 待配对") }
        } catch { fail(error) }
    }

    func control(_ command: Control) async {
        if command.op == .configureLogin {
            guard let settings = command.loginSettings else { return }
            loginSettings = settings
            refreshLogin()
            return
        }
        if command.op == .enableGit || command.op == .disableGit {
            gitEnabled = command.op == .enableGit
            updateGit()
            updateStatus()
            return
        }
        if command.op == .refresh {
            if server == nil { revoke() }
            nextScan = .now
            await scan()
            return
        }
        guard command.token == token, let identity else { return }
        do {
            try requireAttachment(command.token)
            switch command.op {
            case .refreshLogin:
                refreshLogin()
            case .setLoginHosts:
                guard let edit = command.loginHostEdit, let key = loginStatus.key else { return }
                await saveLoginHosts(edit, key: key, token: command.token, revision: loginRevision)
            case .pairLogin:
                guard let fingerprint = command.loginFingerprint, fingerprint == loginStatus.fingerprint,
                      !loginStatus.paired, USBMonitor.consoleUnlocked else { return }
                refreshLogin(confirming: fingerprint)
            case .lock:
                suppressPrompt = usb.entry
                pinMessage = "已锁定"
                endAuthorization()
                try requestPIN()
            case .pair:
                guard server == nil, identity.pairing != pair, hardware.tryAcquire() else { return }
                defer { hardware.release() }
                // The reader was free while the user confirmed the fingerprint.
                let confirmed = try await withCard(token: command.token, serial: identity.pairing.serial) { $0.identity.pairing }
                try requireAttachment(command.token)
                try FileManager.default.createDirectory(at: pairFile.deletingLastPathComponent(),
                                                       withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                try JSONEncoder().encode(confirmed).write(to: pairFile, options: .atomic)
                pair = confirmed
                suppressPrompt = nil
                pinMessage = "待解锁"
                try requestPIN()
            case .unlock:
                guard server == nil, identity.pairing == pair, let vault, let sealed = command.sealedPIN,
                      sealed.count <= 512, !sealed.isEmpty, hardware.tryAcquire() else { return }
                defer { hardware.release() }
                try await withCard(token: command.token, serial: identity.pairing.serial) { card in
                    try await card.checkPINConditions(minimumAttempts: 1)
                    try self.requireAttachment(command.token)
                    guard USBMonitor.consoleUnlocked else { throw ServiceError("请解锁 Mac 后输入 PIN。") }
                    try await vault.verify(sealed, on: card)
                    try self.requireAttachment(command.token)
                    let challenge = Data((0..<32).map { _ in UInt8.random(in: .min ... .max) })
                    _ = try await card.sign(challenge)
                }
                try requireAttachment(command.token)
                let expected = token
                server = try SSHAgentServer(path: runtime.appendingPathComponent("agent.sock").path) { [weak self] frame in
                    guard let self else { return SSHAgentProtocol.failure }
                    return await self.respond(frame, token: expected)
                }
                try Data(identity.pairing.publicKey.utf8).write(to: runtime.appendingPathComponent("active.pub"), options: .atomic)
                ciphertext = sealed
                updateGit()
                status("ready", "已解锁")
                refreshLogin()
            case .refresh, .enableGit, .disableGit, .configureLogin: break
            }
        } catch is ReaderNotReady {
            guard token == command.token else { return }
            if command.op == .pair { status("candidate", "读卡器暂不可用，请稍后重新配对。") }
            else {
                pinMessage = "读卡器暂不可用，请稍后重新输入 PIN。"
                status("pin", pinMessage)
            }
        } catch { if token == command.token { fail(error, manual: true) } }
    }

    private func resetLogin() {
        loginRevision = UUID()
        loginAccess = LoginHostAccess()
        loginHostText = ""
        loginCheck?.cancel()
        loginCheck = nil
        login.stop()
        loginStatus = LoginStatus()
    }

    // An SSH operation verifies the shared 9E identity before accessing 9A.
    // Only a failure of the latter is local to SSH.
    private func handleSlotError(_ error: SlotError) {
        if error.slot == .cardAuth {
            fail(error, manual: true)
        } else {
            resetLogin()
            loginStatus.phase = .keyError(error.localizedDescription)
            updateStatus()
        }
    }

    private func saveLoginHosts(_ edit: LoginHostEdit, key: Data, token expected: String, revision: UUID) async {
        guard !loginStatus.savingHosts, editSession(consoleUnlocked: USBMonitor.consoleUnlocked) == edit.session else {
            updateStatus()
            return
        }
        loginStatus.savingHosts = true
        loginStatus.hostSaveError = nil
        updateStatus()
        defer {
            if revision == loginRevision {
                loginStatus.savingHosts = false
                updateStatus()
            }
        }
        do {
            try await LoginHostFile.save(edit, to: loginHostFile, key: key, authorize: {
                try self.requireAttachment(expected, login: revision)
                return self.editSession(consoleUnlocked: USBMonitor.consoleUnlocked)
            }, sign: { message in
                try await self.signOnCard(message, token: expected, login: revision, editing: edit.session)
            })
            refreshLogin()
        } catch is CancellationError { return }
        catch {
            guard token == expected else { return }
            if error is PINVault.Rejected { fail(error, manual: true); return }
            guard revision == loginRevision else { return }
            if let error = error as? SlotError { handleSlotError(error); return }
            loginStatus.hostSaveError = "白名单未保存 · " + error.localizedDescription
        }
    }

    private func refreshLogin(confirming fingerprint: String? = nil) {
        resetLogin()
        guard loginSettings.enabled, server != nil, let identity, identity.pairing == pair else {
            updateStatus()
            return
        }
        loginStatus.phase = .checking
        updateStatus()
        let expected = token, revision = loginRevision
        loginCheck = Task {
            do {
                let deadline = ContinuousClock.now.advanced(by: CardConnection.acquisitionTimeout)
                try await hardware.acquire(until: deadline)
                defer { hardware.release() }
                try requireAttachment(expected)
                let key = try await withCard(token: expected, serial: identity.pairing.serial, until: deadline) { card in
                    try await card.loginSlot().sshKey
                }
                try requireAttachment(expected)
                guard revision == loginRevision, fingerprint == nil || USBMonitor.consoleUnlocked else { throw CancellationError() }
                loginStatus.key = key
                let pairing = LoginPairing(device: identity.pairing, key: key)
                let file = pairFile.deletingLastPathComponent().appendingPathComponent("paired-login.json")
                loginStatus.paired = try pairing.confirm(fingerprint, in: file)
                if loginStatus.paired { try startLogin(key: key, token: expected, revision: revision) }
                else { loginStatus.phase = .unpaired }
            } catch {
                guard revision == loginRevision, expected == token else { return }
                if let error = error as? SlotError { handleSlotError(error); return }
                loginStatus.phase = .failed(Self.display(error))
            }
            updateStatus()
        }
    }

    private func startLogin(key: Data, token expected: String, revision: UUID) throws {
        let hosts: LoginHostList
        switch try LoginHostFile.load(from: loginHostFile, key: key) {
        case .pendingConfirmation(let draft):
            loginHostText = draft.text
            loginStatus.phase = .confirmHosts
            return
        case .active(let list): hosts = list
        }
        loginHostText = hosts.text
        guard !hosts.routes.isEmpty else {
            loginStatus.phase = .noHosts
            return
        }
        try login.start(key: key, hosts: hosts, available: { [weak self] in
            guard let self else { return false }
            return (try? self.requireAttachment(expected, login: revision)) != nil
        }, sign: { [weak self] request in
            guard let self else { return SSHAgentProtocol.failure }
            let result = await self.sign(request.message, token: expected, login: revision)
            if revision == self.loginRevision {
                let outcome = result == SSHAgentProtocol.failure ? "签名失败" : "已签名"
                let time = Date().formatted(date: .abbreviated, time: .standard)
                self.loginStatus.recent.insert("\(time)  \(outcome)  \(request.username)@\(request.originalHost)", at: 0)
                self.loginStatus.recent = Array(self.loginStatus.recent.prefix(20))
                self.updateStatus()
            }
            return result
        })
        loginStatus.phase = .ready(hostCount: hosts.routes.count)
    }

    private func respond(_ frame: Data, token expected: String) async -> Data {
        guard let identity, identity.pairing == pair, server != nil, (try? requireAttachment(expected)) != nil,
              let request = SSHAgentProtocol.request(frame, key: identity.sshKey) else { return SSHAgentProtocol.failure }
        switch request {
        case .identities: return SSHAgentProtocol.identity(identity.sshKey)
        case .sign(let message): return await sign(message, token: expected)
        }
    }

    // Git, SSH and explicit allowlist updates share the card queue and PIN
    // retry budget. Recheck the grant after waiting and before each APDU.
    private func signOnCard(_ message: Data, token expected: String, login revision: UUID?,
                            editing session: UUID? = nil) async throws -> Data {
        guard let identity, identity.pairing == pair, server != nil else { throw CancellationError() }
        let deadline = ContinuousClock.now.advanced(by: CardConnection.acquisitionTimeout)
        try await hardware.acquire(until: deadline)
        defer { hardware.release() }
        try requireAttachment(expected, login: revision, editing: session)
        let signature = try await withCard(token: expected, serial: identity.pairing.serial, login: revision,
                                           editing: session, until: deadline) { card in
            let slot: PIVCard
            if revision != nil {
                guard self.loginStatus.ready || session != nil, let key = self.loginStatus.key else { throw CancellationError() }
                slot = try await card.loginSlot(expected: key)
            } else { slot = card }
            return try await slot.signAfterReset(message, checkAttachment: {
                try self.requireAttachment(expected, login: revision, editing: session)
            }) {
                guard let vault = self.vault, let ciphertext = self.ciphertext else { throw ServiceError("本次 PIN 授权已失效。") }
                try await vault.verify(ciphertext, on: slot)
            }
        }
        try requireAttachment(expected, login: revision, editing: session)
        return signature
    }

    private func sign(_ message: Data, token expected: String, login revision: UUID? = nil) async -> Data {
        do {
            let signature = try await signOnCard(message, token: expected, login: revision)
            try requireAttachment(expected, login: revision)
            status("ready", "已解锁")
            return SSHAgentProtocol.signed(signature)
        } catch is ReaderNotReady {
            if token == expected { status("ready", "读卡器暂不可用，本次签名授权仍有效。") }
        } catch {
            guard token == expected else { return SSHAgentProtocol.failure }
            // A rejected PIN consumes the shared retry budget even if the
            // requesting client has gone away. Slot-specific failures do not.
            if error is PINVault.Rejected || (revision == nil && !Task.isCancelled) {
                fail(error, manual: true)
            } else if let revision, (try? requireAttachment(expected, login: revision)) != nil {
                if let error = error as? SlotError { handleSlotError(error); return SSHAgentProtocol.failure }
                resetLogin()
                loginStatus.phase = .failed("SSH 登录已暂停 · " + Self.display(error))
                updateStatus()
            }
        }
        return SSHAgentProtocol.failure
    }
}
