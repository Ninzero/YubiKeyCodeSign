import Darwin
import Foundation
import SigningShared
import YubiKit

/// Replacing the session invalidates queued work for just this slot.
@MainActor
private final class SlotSession {
    let slot: KeySlot
    var status: SlotStatus?
    var check: Task<Void, Never>?

    init(_ slot: KeySlot) { self.slot = slot }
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
    private var pair: Pairing?
    private var token = UUID().uuidString
    private var identity: CardIdentity?
    private var vault: PINVault?
    private var ciphertext: Data?
    private var unlocked: Bool {
        ciphertext != nil && vault != nil && identity != nil && identity?.pairing == pair?.device
    }
    private var gitServer: SSHAgentServer?
    private var gitSession = SlotSession(.git)
    private var loginSession = SlotSession(.login)
    private let login: LoginAgent
    private var loginSettings = LoginSettings()
    private var loginStatus = LoginStatus()
    private var loginAccess = LoginHostAccess()
    private var loginHostText = ""
    private var loginHostFile: URL { pairFile.deletingLastPathComponent().appendingPathComponent("ssh-login.conf") }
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
        pair = Pairing.load(from: pairFile)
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
                                  serial: identity?.pairing.serial, certificate: identity?.pairing.certificate,
                                  sealingKey: state == "pin" ? vault?.publicRepresentation : nil, prompt: prompt,
                                  git: gitSession.status, gitError: gitError,
                                  ssh: loginSession.status, login: currentLoginStatus)
        guard event != lastStatus else { return }
        lastStatus = event
        Self.emit(event)
    }

    private func editSession(consoleUnlocked: Bool) -> UUID? {
        let paired = loginSettings.enabled && loginSession.status?.pairedKey != nil
        return loginAccess.update(unlocked: unlocked && usb.present, paired: paired, consoleUnlocked: consoleUnlocked)
    }

    private var currentLoginStatus: LoginStatus? {
        guard loginSession.status?.pairedKey != nil else { return nil }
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

    private func requireAttachment(_ expected: String, signing access: SlotSession? = nil, editing session: UUID? = nil) throws {
        guard expected == token, getppid() == parent, usb.present, !Task.isCancelled else {
            throw ServiceError("本次连接已结束。")
        }
        if let access {
            guard unlocked, access === self.session(for: access.slot), access.status?.pairedKey != nil else {
                throw CancellationError()
            }
            if access.slot == .login, !loginSettings.allowLocked && !USBMonitor.consoleUnlocked {
                throw CancellationError()
            }
        }
        if let session {
            guard session == editSession(consoleUnlocked: USBMonitor.consoleUnlocked) else { throw CancellationError() }
        }
    }

    private func updateGit() {
        do {
            if gitEnabled, gitServer != nil {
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
        ciphertext = nil
        vault = nil
        reset(.git)
        reset(.login)
    }

    func revoke() {
        endAuthorization()
        usb.clear()
        identity = nil
        nextScan = .now
    }

    private func withCard<T>(token expected: String, serial: UInt?, signing access: SlotSession? = nil,
                             editing session: UUID? = nil,
                             until deadline: ContinuousClock.Instant = .now.advanced(by: CardConnection.acquisitionTimeout),
                             _ operation: @MainActor (PIVCard) async throws -> T) async throws -> T {
        do {
            return try await PIVCard.withCard(trust: trust, serial: serial, expected: identity, until: deadline,
                                              checkAttachment: {
                                                  try self.requireAttachment(expected, signing: access, editing: session)
                                              }, perform: operation)
        } catch {
            // Device identity and the PIN retry budget are shared. Even if the
            // caller disconnected, revoke before another slot can use the card.
            if token == expected, unlocked, error is DeviceMismatch || error is PINVault.Rejected || error is PINUnavailable {
                fail(error, manual: true)
            }
            throw error
        }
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
        pinMessage = manual ? message : "待解锁"
        revoke()
        status("unavailable", message)
        if !manual { nextScan = .now.advanced(by: .seconds(4)) }
    }

    static func display(_ error: Error) -> String {
        if let e = error as? DeviceMismatch { return e.localizedDescription }
        if let e = error as? SlotError { return e.localizedDescription }
        if let e = error as? ServiceError { return e.localizedDescription }
        if let e = error as? PINVault.Rejected { return e.localizedDescription }
        if let e = error as? PINUnavailable { return e.localizedDescription }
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
                if !unlocked, identity.pairing == pair?.device { try requestPIN() }
                else if loginSession.status?.pairedKey != nil { updateStatus() }
                return
            }
            guard !devices.isEmpty else { status("absent", "等待插入"); return }
            guard let entry = USBMonitor.choose(in: devices, pairedSerial: pair?.device.serial) else {
                status("unavailable", "请暂时只插入要使用的 YubiKey，以确定 USB 连接。")
                return
            }
            guard ContinuousClock.now >= nextScan, hardware.tryAcquire() else { return }
            defer { hardware.release() }
            try usb.watch(entry)
            let expected = token
            let serial = devices[entry].flatMap { $0 == 0 ? nil : $0 } ?? (devices.count > 1 ? pair?.device.serial : nil)
            let found: CardIdentity
            do {
                found = try await withCard(token: expected, serial: serial) { $0.identity }
                try requireAttachment(expected)
            } catch {
                if expected == token { fail(error) }
                return
            }
            identity = found
            if found.pairing == pair?.device { try requestPIN() }
            else { status("candidate", "待配对") }
        } catch { fail(error) }
    }

    func control(_ command: Control) async {
        if command.op == .configureLogin {
            guard let settings = command.loginSettings else { return }
            loginSettings = settings
            refresh(.login)
            return
        }
        if command.op == .enableGit || command.op == .disableGit {
            gitEnabled = command.op == .enableGit
            refresh(.git)
            return
        }
        if command.op == .refresh {
            if !unlocked { revoke() }
            nextScan = .now
            await scan()
            return
        }
        guard command.token == token, let identity else { return }
        do {
            try requireAttachment(command.token)
            switch command.op {
            case .refreshKey:
                guard let slot = command.slot, unlocked else { return }
                refresh(slot)
            case .setLoginHosts:
                guard let edit = command.loginHostEdit, let key = loginSession.status?.pairedKey else { return }
                await saveLoginHosts(edit, key: key, token: command.token, access: loginSession)
            case .pairKey:
                guard let slot = command.slot, let fingerprint = command.fingerprint,
                      case .unpaired(let key) = session(for: slot).status,
                      fingerprint == LoginSettings.fingerprint(key), USBMonitor.consoleUnlocked else { return }
                refresh(slot, confirming: fingerprint)
            case .lock:
                guard identity.pairing == pair?.device else { return }
                suppressPrompt = usb.entry
                pinMessage = "已锁定"
                endAuthorization()
                try requestPIN()
            case .pair:
                guard !unlocked, identity.pairing != pair?.device, USBMonitor.consoleUnlocked, hardware.tryAcquire() else { return }
                defer { hardware.release() }
                // The reader was free while the user confirmed the fingerprint.
                let confirmed = try await withCard(token: command.token, serial: identity.pairing.serial) { $0.identity.pairing }
                try requireAttachment(command.token)
                guard confirmed == identity.pairing, USBMonitor.consoleUnlocked else { return }
                let pairing = Pairing(device: confirmed)
                try pairing.save(to: pairFile)
                pair = pairing
                suppressPrompt = nil
                pinMessage = "待解锁"
                try requestPIN()
            case .unlock:
                guard !unlocked, identity.pairing == pair?.device, let vault, let sealed = command.sealedPIN,
                      sealed.count <= 512, !sealed.isEmpty, hardware.tryAcquire() else { return }
                defer { hardware.release() }
                try await withCard(token: command.token, serial: identity.pairing.serial) { card in
                    try await card.checkPINAttempts(minimum: 1)
                    try self.requireAttachment(command.token)
                    guard USBMonitor.consoleUnlocked else { throw ServiceError("请解锁 Mac 后输入 PIN。") }
                    try await vault.verify(sealed, on: card)
                }
                try requireAttachment(command.token)
                ciphertext = sealed
                status("ready", "已解锁")
                refresh(.git)
                refresh(.login)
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

    private func session(for slot: KeySlot) -> SlotSession { slot == .git ? gitSession : loginSession }

    private func reset(_ slot: KeySlot) {
        session(for: slot).check?.cancel()
        switch slot {
        case .git:
            gitSession = SlotSession(.git)
            gitServer?.stop()
            gitServer = nil
            unlink(runtime.appendingPathComponent("active.pub").path)
            updateGit()
        case .login:
            loginSession = SlotSession(.login)
            loginAccess = LoginHostAccess()
            loginHostText = ""
            login.stop()
            loginStatus = LoginStatus()
        }
    }

    private func refresh(_ slot: KeySlot, confirming fingerprint: String? = nil) {
        reset(slot)
        let enabled = slot == .git ? gitEnabled : loginSettings.enabled
        guard enabled, unlocked, let identity else { updateStatus(); return }
        let expected = token, access = session(for: slot)
        access.status = .checking
        updateStatus()
        access.check = Task {
            do {
                let deadline = ContinuousClock.now.advanced(by: CardConnection.acquisitionTimeout)
                try await hardware.acquire(until: deadline)
                defer { hardware.release() }
                try requireAttachment(expected)
                let key = try await withCard(token: expected, serial: identity.pairing.serial, until: deadline) { card in
                    try await card.signingSlot(slot).sshKey
                }
                try requireAttachment(expected)
                guard access === session(for: slot), var pairing = pair, pairing.device == identity.pairing else { return }
                if let fingerprint {
                    guard USBMonitor.consoleUnlocked else { throw ServiceError("请解锁 Mac 后重新配对。") }
                    try pairing.confirm(slot, key: key, fingerprint: fingerprint, in: pairFile)
                    pair = pairing
                }
                if pairing[slot] != key {
                    access.status = .unpaired(key)
                } else {
                    access.status = .paired(key)
                    switch slot {
                    case .git:
                        try startGit(key: key, token: expected, access: access)
                    case .login:
                        // A bad host file must leave the confirmed 9A available to repair it.
                        do { try startLogin(key: key, token: expected, access: access) }
                        catch { loginStatus.phase = .failed(Self.display(error)) }
                    }
                }
            } catch {
                guard access === session(for: slot), expected == token else { return }
                access.status = Self.slotFailure(error)
            }
            updateStatus()
        }
    }

    private static func slotFailure(_ error: Error) -> SlotStatus {
        if let error = error as? SlotError { return .keyError(error.localizedDescription) }
        return .failed(display(error))
    }

    private func suspend(_ access: SlotSession, error: Error) {
        guard access === session(for: access.slot) else { return }
        reset(access.slot)
        session(for: access.slot).status = Self.slotFailure(error)
        updateStatus()
    }

    private func saveLoginHosts(_ edit: LoginHostEdit, key: Data, token expected: String, access: SlotSession) async {
        guard !loginStatus.savingHosts, editSession(consoleUnlocked: USBMonitor.consoleUnlocked) == edit.session else {
            updateStatus()
            return
        }
        loginStatus.savingHosts = true
        loginStatus.hostSaveError = nil
        updateStatus()
        defer {
            if access === loginSession {
                loginStatus.savingHosts = false
                updateStatus()
            }
        }
        do {
            try await LoginHostFile.save(edit, to: loginHostFile, key: key, authorize: {
                try self.requireAttachment(expected, signing: access)
                return self.editSession(consoleUnlocked: USBMonitor.consoleUnlocked)
            }, sign: { message in
                try await self.signOnCard(message, token: expected, access: access, editing: edit.session)
            })
            refresh(.login)
        } catch is CancellationError { return }
        catch {
            guard token == expected, access === loginSession else { return }
            if error is SlotError { suspend(access, error: error); return }
            loginStatus.hostSaveError = "白名单未保存 · " + error.localizedDescription
        }
    }

    private func startGit(key: Data, token expected: String, access: SlotSession) throws {
        let server = try SSHAgentServer(path: runtime.appendingPathComponent("agent.sock").path) { [weak self] frame in
            guard let self, (try? self.requireAttachment(expected, signing: access)) != nil,
                  let request = SSHAgentProtocol.request(frame, key: key) else { return SSHAgentProtocol.failure }
            switch request {
            case .identities: return SSHAgentProtocol.identity(key)
            case .sign(let message): return await self.sign(message, token: expected, access: access)
            }
        }
        do {
            let text = "ssh-ed25519 " + key.base64EncodedString()
            try Data(text.utf8).write(to: runtime.appendingPathComponent("active.pub"), options: .atomic)
        } catch {
            server.stop()
            throw error
        }
        gitServer = server
        updateGit()
    }

    private func startLogin(key: Data, token expected: String, access: SlotSession) throws {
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
            return (try? self.requireAttachment(expected, signing: access)) != nil
        }, sign: { [weak self] request in
            guard let self else { return SSHAgentProtocol.failure }
            let result = await self.sign(request.message, token: expected, access: access)
            if access === self.loginSession {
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

    // Git, SSH and explicit allowlist updates share the card queue and PIN
    // retry budget. Recheck the grant after waiting and before each APDU.
    private func signOnCard(_ message: Data, token expected: String, access: SlotSession,
                            editing session: UUID? = nil) async throws -> Data {
        guard let identity, let key = access.status?.pairedKey, pair?[access.slot] == key,
              access.slot == .git || loginStatus.ready || session != nil else { throw CancellationError() }
        let deadline = ContinuousClock.now.advanced(by: CardConnection.acquisitionTimeout)
        try await hardware.acquire(until: deadline)
        defer { hardware.release() }
        try requireAttachment(expected, signing: access, editing: session)
        let signature = try await withCard(token: expected, serial: identity.pairing.serial, signing: access,
                                           editing: session, until: deadline) { card in
            let slot = try await card.signingSlot(access.slot, expected: key)
            return try await slot.signAfterReset(message, checkAttachment: {
                try self.requireAttachment(expected, signing: access, editing: session)
            }) {
                guard let vault = self.vault, let ciphertext = self.ciphertext else { throw CancellationError() }
                try await vault.verify(ciphertext, on: card)
            }
        }
        try requireAttachment(expected, signing: access, editing: session)
        return signature
    }

    private func sign(_ message: Data, token expected: String, access: SlotSession) async -> Data {
        do {
            let signature = try await signOnCard(message, token: expected, access: access)
            try requireAttachment(expected, signing: access)
            status("ready", "已解锁")
            return SSHAgentProtocol.signed(signature)
        } catch is ReaderNotReady {
            if token == expected { status("ready", "读卡器暂不可用，本次签名授权仍有效。") }
        } catch {
            if (try? requireAttachment(expected, signing: access)) != nil { suspend(access, error: error) }
        }
        return SSHAgentProtocol.failure
    }
}
