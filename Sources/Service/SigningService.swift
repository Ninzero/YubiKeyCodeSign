import Darwin
import Foundation
import SigningShared
import YubiKit

/// Replacing an instance revokes pending work for one use, even if the
/// two purposes are backed by the very same key.
@MainActor
private final class PurposeSession {
    let purpose: KeyPurpose
    var status: SlotStatus?
    var check: Task<Void, Never>?

    init(_ purpose: KeyPurpose) { self.purpose = purpose }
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
    private var inventory: SlotInventory?
    private var scanning = false
    private var savingBindings = false
    private var bindingError: String?
    private var active: Bool { identity != nil && identity?.pairing == pair?.device }
    private var bindings: KeyBindings { pair?.bindings ?? .init() }
    private let prompts = InteractionGate()
    private var once: SealedPIN?
    private var onceTask: (purpose: KeyPurpose, task: Task<Void, Never>)?
    private var offerOnce = true
    private var pinAuthorization: PINAuthorization {
        if once != nil { return .authorized }
        return onceTask == nil ? .idle : .authorizing
    }
    private var gitServer: GitAgent?
    private var gitApps = GitAppPolicy()
    private var gitAppsError: String?
    private var gitAppsRequestID: UUID?
    private var gitAppsFile: URL { pairFile.deletingLastPathComponent().appendingPathComponent("git-apps.json") }
    private var gitSession = PurposeSession(.git)
    private var loginSession = PurposeSession(.login)
    private let login: LoginAgent
    private var loginSettings = LoginSettings()
    private var loginStatus = LoginStatus()
    private var loginHistory: LoginHistory
    private var loginAccess = LoginHostAccess()
    private var loginHostText = ""
    private var previousLoginKey: Data?
    private var loginHostFile: URL { pairFile.deletingLastPathComponent().appendingPathComponent("ssh-login.conf") }
    private var nextScan = ContinuousClock.now
    private var previousDevices: [UInt64: UInt] = [:]
    private var notice: String?
    private var lastStatus: ServiceStatus?
    private let hardware = CardAccessQueue()
    private var deferredChecks: Set<KeyPurpose> = []
    private var consoleGeneration = UUID()

    init(parent: pid_t, trust: DeviceTrust, executable: URL, gitEnabled: Bool) throws {
        self.parent = parent
        self.trust = trust
        self.executable = executable
        self.gitEnabled = gitEnabled
        runtime = SigningHistory.current.runtime
        pairFile = SigningHistory.current.directory.appendingPathComponent("paired-device.json")
        pair = Pairing.load(from: pairFile)
        guard let fd = try git.acquireServiceLock() else { throw ServiceError("另一个 YubiKeyCodeSign 实例正在运行。") }
        instanceLock = fd
        login = LoginAgent(runtime: runtime)
        loginHistory = LoginHistory(store: .current)
        do { gitApps = try GitAppPolicy.load(from: gitAppsFile) }
        catch {
            gitApps = GitAppPolicy(enabled: true)
            gitAppsError = "无法读取应用白名单，全部转交原签名程序。请重新添加应用或关闭限制。"
        }
        unlink(runtime.appendingPathComponent("agent.sock").path)
        unlink(runtime.appendingPathComponent("active.pub").path)
        updateGit()
        usb.onRemoval = { [weak self] in
            self?.revoke()
            self?.status("absent", "等待插入")
        }
        prompts.changed = { [weak self] in self?.updateStatus() }
    }

    deinit { close(instanceLock) }

    static func emit(_ event: ServiceStatus) {
        guard var frame = try? JSONEncoder().encode(event) else { return }
        frame.append(10)
        try? FileHandle.standardOutput.write(contentsOf: frame)
    }

    private func status(_ state: String, _ message: String) {
        let event = ServiceStatus(state, token: token, message: message, paired: pair != nil,
                                  deviceType: identity?.deviceType, serial: identity?.pairing.serial,
                                  certificate: identity?.pairing.certificate,
                                  git: gitSession.status, gitError: gitError,
                                  gitApps: gitApps.status(error: gitAppsError, requestID: gitAppsRequestID),
                                  ssh: loginSession.status,
                                  login: currentLoginStatus, bindings: bindings, slots: inventory?.slots ?? [],
                                  scanning: scanning, inventoryID: inventory?.id, bindingError: bindingError,
                                  savingBindings: savingBindings, consoleUnlocked: USBMonitor.consoleUnlocked,
                                  pinAuthorization: pinAuthorization, interaction: prompts.current)
        guard event != lastStatus else { return }
        lastStatus = event
        Self.emit(event)
    }

    private func updateStatus() {
        guard let identity else { return }
        if identity.pairing != pair?.device { status("candidate", notice ?? "待配对") }
        else { status("ready", notice ?? "已连接") }
    }

    private func editSession(consoleUnlocked: Bool) -> UUID? {
        let paired = loginSettings.enabled && loginSession.status?.pairedKey != nil
        return loginAccess.update(unlocked: active && usb.present, paired: paired, consoleUnlocked: consoleUnlocked)
    }

    private var currentLoginStatus: LoginStatus? {
        guard loginSession.status?.pairedKey != nil else { return nil }
        var status = loginStatus
        status.recent = loginHistory.recent
        let unlocked = USBMonitor.consoleUnlocked
        if let session = editSession(consoleUnlocked: unlocked) {
            status.editor = LoginHostEdit(session: session, text: loginHostText)
        }
        if status.ready && !unlocked && bindings.login?.allowsLockedUse(for: .login, allowLockedLogin: loginSettings.allowLocked) != true {
            status.phase = .paused
        }
        return status
    }

    private func requireAttachment(_ expected: String, signing access: PurposeSession? = nil, editing session: UUID? = nil) throws {
        guard expected == token, getppid() == parent, usb.present, !Task.isCancelled else { throw CancellationError() }
        if let access {
            guard active, access === self.session(for: access.purpose), let binding = bindings[access.purpose],
                  access.status?.pairedKey == binding.key, binding.pin != .once || once != nil else {
                throw CancellationError()
            }
            if !USBMonitor.consoleUnlocked && !binding.allowsLockedUse(for: access.purpose, allowLockedLogin: loginSettings.allowLocked) {
                throw CancellationError()
            }
        }
        if let session {
            guard session == editSession(consoleUnlocked: USBMonitor.consoleUnlocked) else { throw CancellationError() }
        }
    }

    private func requireConsole(_ generation: UUID) throws {
        guard generation == consoleGeneration, USBMonitor.consoleUnlocked else { throw CancellationError() }
    }

    private func updateGit() {
        do {
            if gitEnabled, gitServer != nil {
                let bin = executable.deletingLastPathComponent()
                try git.activate(helper: bin.appendingPathComponent("git-ssh-sign"), holding: instanceLock)
            } else {
                try git.withdraw(holding: instanceLock)
            }
            gitError = nil
        } catch { gitError = error.localizedDescription }
    }

    func revoke() {
        identity = nil
        token = UUID().uuidString
        onceTask?.task.cancel()
        onceTask = nil
        once = nil
        offerOnce = true
        inventory = nil
        scanning = false
        savingBindings = false
        bindingError = nil
        notice = nil
        deferredChecks.removeAll()
        reset(.git)
        reset(.login)
        if let current = prompts.current { prompts.cancel(id: current.id) }
        usb.clear()
        nextScan = .now
    }

    private func withCard<T>(token expected: String, serial: UInt?, signing access: PurposeSession? = nil,
                             editing session: UUID? = nil, checking binding: KeyBinding? = nil,
                             until deadline: ContinuousClock.Instant = .now.advanced(by: CardConnection.acquisitionTimeout),
                             _ operation: @MainActor (PIVCard) async throws -> T) async throws -> T {
        do {
            return try await PIVCard.withCard(trust: trust, serial: serial, expected: identity, until: deadline,
                                              checkAttachment: {
                                                  try self.requireAttachment(expected, signing: access, editing: session)
                                              }, perform: operation)
        } catch {
            // Revoke before the next waiter can submit a cached PIN.
            if token == expected {
                if error is DeviceMismatch { fail(error) }
                else if error is PINVault.Rejected || error is PINUnavailable {
                    clearOnce()
                    notice = Self.display(error)
                    updateStatus()
                } else if let error = error as? SlotError, let binding {
                    invalidate(binding, reason: error.localizedDescription)
                }
            }
            throw error
        }
    }

    private func fail(_ error: Error) {
        revoke()
        status("unavailable", Self.display(error))
        nextScan = .now.advanced(by: .seconds(4))
    }

    static func display(_ error: Error) -> String {
        if let e = error as? DeviceMismatch { return e.localizedDescription }
        if let e = error as? SlotError { return e.localizedDescription }
        if let e = error as? ServiceError { return e.localizedDescription }
        if let e = error as? PINVault.Rejected { return e.localizedDescription }
        if let e = error as? PINUnavailable { return e.localizedDescription }
        if let e = error as? ReaderNotReady { return e.localizedDescription }
        if error is CancellationError { return "操作已取消" }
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
            }
            let unlocked = USBMonitor.consoleUnlocked
            if identity != nil {
                if !unlocked {
                    consoleGeneration = UUID()
                    _ = editSession(consoleUnlocked: false)
                    if let current = prompts.current { prompts.cancel(id: current.id) }
                } else if active {
                    for purpose in deferredChecks { refresh(purpose) }
                    promptOnceIfNeeded()
                }
                updateStatus()
                return
            }
            guard !devices.isEmpty else { status("absent", "等待插入"); return }
            guard unlocked else { status("unavailable", "解锁 Mac 后连接"); return }
            guard let entry = USBMonitor.choose(in: devices, pairedSerial: pair?.device.serial) else {
                status("unavailable", "请暂时只插入要使用的 YubiKey，以确定 USB 连接。")
                return
            }
            guard ContinuousClock.now >= nextScan, hardware.tryAcquire() else { return }
            defer { hardware.release() }
            try usb.watch(entry)
            let expected = token
            let serial = devices[entry].flatMap { $0 == 0 ? nil : $0 } ?? (devices.count > 1 ? pair?.device.serial : nil)
            do {
                let (found, inventory) = try await withCard(token: expected, serial: serial) { card in
                    let candidate = card.identity.pairing != self.pair?.device
                    return (card.identity, candidate ? try await SlotInventory(slots: card.inventory()) : nil)
                }
                try requireAttachment(expected)
                identity = found
                self.inventory = inventory
                if active { refresh(.git); refresh(.login) }
                updateStatus()
            } catch {
                if expected == token { fail(error) }
            }
        } catch { fail(error) }
    }

    func control(_ command: Control) async {
        // Preferences take effect even if the device has not been found yet.
        switch command.op {
        case .setGitApps:
            guard command.token == token, USBMonitor.consoleUnlocked, let edit = command.gitAppEdit else { return }
            gitAppsRequestID = command.requestID
            do {
                try gitApps.apply(edit, to: gitAppsFile)
                gitAppsError = nil
                gitServer?.update(gitApps)
            } catch {
                gitAppsError = "应用白名单未更新。" + error.localizedDescription
            }
            if let lastStatus { status(lastStatus.state, lastStatus.message) }
            return
        case .configureLogin:
            guard let settings = command.loginSettings else { return }
            let enabling = !loginSettings.enabled && settings.enabled
            loginSettings = settings
            preferenceChanged(.login, offerPIN: enabling)
            return
        case .enableGit, .disableGit:
            let enabling = !gitEnabled && command.op == .enableGit
            gitEnabled = command.op == .enableGit
            preferenceChanged(.git, offerPIN: enabling)
            return
        case .refresh:
            nextScan = .now
            await scan()
            return
        default: break
        }
        guard command.token == token, let identity, usb.present else { return }
        if command.op == .revokePIN, active, once != nil {
            clearOnce()
            updateStatus()
            return
        }
        if command.op == .pause, active, let purpose = command.purpose,
           session(for: purpose).status?.pairedKey != nil {
            reset(purpose, to: .paused)
            updateStatus()
            return
        }
        guard USBMonitor.consoleUnlocked else { return }
        switch command.op {
        case .pair:
            guard identity.pairing != pair?.device else { return }
            await pairDevice(identity, token: command.token)
        case .resume:
            guard active, let purpose = command.purpose, session(for: purpose).status == .paused else { return }
            refresh(purpose, resuming: true)
        case .scanSlots:
            guard active else { return }
            await scanSlots(identity, token: command.token)
        case .bind:
            guard active, let proposal = command.bindings else { return }
            await bind(proposal, id: command.requestID, identity: identity, token: command.token)
        case .refreshKey:
            guard active, let purpose = command.purpose else { return }
            refresh(purpose)
        case .authorize:
            promptOnceIfNeeded(requested: true)
        case .providePIN:
            if let id = command.requestID, let sealed = command.sealedPIN { prompts.submit(sealed, id: id) }
        case .cancelInteraction:
            if let id = command.requestID { prompts.cancel(id: id) }
        case .setLoginHosts:
            guard let edit = command.loginHostEdit, let key = loginSession.status?.pairedKey else { return }
            await saveLoginHosts(edit, key: key, token: command.token, access: loginSession)
        case .pause, .revokePIN, .refresh, .enableGit, .disableGit, .configureLogin, .setGitApps: break
        }
    }

    private func pairDevice(_ device: CardIdentity, token expected: String) async {
        let generation = consoleGeneration
        do {
            let deadline = ContinuousClock.now.advanced(by: CardConnection.acquisitionTimeout)
            try await hardware.acquire(until: deadline)
            defer { hardware.release() }
            try requireAttachment(expected)
            let confirmed = try await withCard(token: expected, serial: device.pairing.serial, until: deadline) { $0.identity.pairing }
            try requireAttachment(expected)
            try requireConsole(generation)
            guard device.pairing == confirmed else { throw DeviceMismatch() }
            let pairing = Pairing(device: confirmed)
            try pairing.save(to: pairFile)
            previousLoginKey = pair?.bindings.login?.key
            pair = pairing
            token = UUID().uuidString
            notice = nil
            refresh(.git)
            refresh(.login)
        } catch {
            if token == expected { notice = Self.display(error); updateStatus() }
        }
    }

    private func scanSlots(_ device: CardIdentity, token expected: String) async {
        guard !scanning, !savingBindings else { return }
        let generation = consoleGeneration
        scanning = true
        bindingError = nil
        updateStatus()
        defer {
            if token == expected { scanning = false; updateStatus() }
        }
        do {
            let deadline = ContinuousClock.now.advanced(by: CardConnection.acquisitionTimeout)
            try await hardware.acquire(until: deadline)
            defer { hardware.release() }
            try requireAttachment(expected)
            let slots = try await withCard(token: expected, serial: device.pairing.serial, until: deadline) { card in
                try await card.inventory()
            }
            try requireAttachment(expected)
            try requireConsole(generation)
            inventory = SlotInventory(slots: slots)
            for purpose in KeyPurpose.allCases {
                guard let binding = bindings[purpose], let status = session(for: purpose).status,
                      status.pairedKey != nil || status == .needsPIN,
                      let item = slots.first(where: { $0.slot == binding.slot }), item.binding != binding else { continue }
                invalidate(binding, reason: item.problem ?? "\(binding.slot.name) 密钥或策略已更改，请重新确认。")
            }
        } catch {
            if token == expected { inventory = nil; bindingError = Self.display(error) }
        }
    }

    private func bind(_ proposal: KeyBindings, id: UUID?, identity device: CardIdentity, token expected: String) async {
        guard !savingBindings, !scanning else { return }
        guard let snapshot = inventory, snapshot.id == id else {
            bindingError = "槽位列表已更改，请重新扫描。"
            updateStatus()
            return
        }
        let generation = consoleGeneration, old = bindings
        savingBindings = true
        bindingError = nil
        updateStatus()
        defer {
            if token == expected { savingBindings = false; updateStatus() }
        }
        do {
            let deadline = ContinuousClock.now.advanced(by: CardConnection.acquisitionTimeout)
            try await hardware.acquire(until: deadline)
            defer { hardware.release() }
            try requireAttachment(expected)
            try await withCard(token: expected, serial: device.pairing.serial, until: deadline) { card in
                try await snapshot.confirm(proposal, replacing: old, id: id) { try await card.inspect($0) }
            }
            try requireAttachment(expected)
            try requireConsole(generation)
            let pairing = Pairing(device: device.pairing, bindings: proposal)
            try pairing.save(to: pairFile)
            if old.login?.key != proposal.login?.key, let oldKey = old.login?.key { previousLoginKey = oldKey }
            pair = pairing
            inventory = SlotInventory(slots: snapshot.slots)
            notice = nil
            for purpose in KeyPurpose.allCases where old[purpose] != proposal[purpose] {
                preferenceChanged(purpose, offerPIN: true)
            }
        } catch {
            if token == expected { bindingError = Self.display(error) }
        }
    }

    private func session(for purpose: KeyPurpose) -> PurposeSession { purpose == .git ? gitSession : loginSession }
    private func enabled(_ purpose: KeyPurpose) -> Bool { purpose == .git ? gitEnabled : loginSettings.enabled }

    private func preferenceChanged(_ purpose: KeyPurpose, offerPIN: Bool) {
        if onceTask?.purpose == purpose { cancelOncePrompt() }
        if !KeyPurpose.allCases.contains(where: { enabled($0) && bindings[$0]?.pin == .once }) {
            clearOnce()
        } else if offerPIN, enabled(purpose), bindings[purpose]?.pin == .once, session(for: purpose).status != .paused {
            offerOnce = true
        }
        refresh(purpose)
    }

    private func reset(_ purpose: KeyPurpose, to status: SlotStatus? = nil) {
        if once == nil, onceTask?.purpose == purpose || session(for: purpose).status == .needsPIN { cancelOncePrompt() }
        session(for: purpose).check?.cancel()
        deferredChecks.remove(purpose)
        switch purpose {
        case .git:
            gitSession = PurposeSession(.git)
            gitServer?.stop()
            gitServer = nil
            unlink(runtime.appendingPathComponent("active.pub").path)
            updateGit()
        case .login:
            loginSession = PurposeSession(.login)
            loginAccess = LoginHostAccess()
            loginHostText = ""
            login.stop()
            loginStatus = LoginStatus()
        }
        session(for: purpose).status = status
        if let current = prompts.current, current.purpose == purpose { prompts.cancel(id: current.id) }
    }

    private func refresh(_ purpose: KeyPurpose, resuming: Bool = false) {
        defer { updateStatus() }
        // A recheck or a settings change must not silently resume a paused use.
        if !resuming, session(for: purpose).status == .paused, enabled(purpose), bindings[purpose] != nil { return }
        reset(purpose)
        guard active, enabled(purpose), let identity else { return }
        let expected = token, access = session(for: purpose)
        guard let binding = bindings[purpose] else { access.status = .unbound; return }
        access.status = .checking
        guard USBMonitor.consoleUnlocked else { deferredChecks.insert(purpose); return }
        access.check = Task {
            do {
                let deadline = ContinuousClock.now.advanced(by: CardConnection.acquisitionTimeout)
                try await hardware.acquire(until: deadline)
                defer { hardware.release() }
                try requireAttachment(expected)
                try await withCard(token: expected, serial: identity.pairing.serial, checking: binding, until: deadline) { card in
                    _ = try await card.signingSlot(binding)
                }
                try requireAttachment(expected)
                guard access === session(for: purpose) else { return }
                guard USBMonitor.consoleUnlocked else { deferredChecks.insert(purpose); return }
                if binding.pin == .once && once == nil {
                    access.status = .needsPIN
                    promptOnceIfNeeded()
                } else {
                    access.status = .paired(binding.key)
                    switch purpose {
                    case .git:
                        try startGit(binding: binding, token: expected, access: access)
                    case .login:
                        do { try startLogin(key: binding.key, token: expected, access: access) }
                        catch { loginStatus.phase = .failed(Self.display(error)) }
                    }
                }
            } catch {
                guard access === session(for: purpose), expected == token else { return }
                access.status = .failed(Self.display(error))
            }
            updateStatus()
        }
    }

    private func invalidate(_ binding: KeyBinding, reason: String) {
        for purpose in bindings.purposes(using: binding) where enabled(purpose) && session(for: purpose).status != .paused {
            reset(purpose, to: .keyError(reason))
        }
        if !KeyPurpose.allCases.contains(where: {
            let status = session(for: $0).status
            guard let key = bindings[$0], key.pin == .once else { return false }
            return status?.pairedKey != nil || status == .checking || (status == .paused && key != binding)
        }) {
            once = nil
        }
        updateStatus()
    }

    private func cancelOncePrompt() {
        guard let pending = onceTask else { return }
        pending.task.cancel()
        onceTask = nil
        offerOnce = true
        if let current = prompts.current, current.purpose == nil { prompts.cancel(id: current.id) }
    }

    private func clearOnce() {
        cancelOncePrompt()
        once = nil
        offerOnce = false
        for purpose in onceUses.running {
            reset(purpose, to: .needsPIN)
        }
    }

    private var onceUses: PINOnceUses {
        PINOnceUses(bindings: bindings, git: gitSession.status, ssh: loginSession.status)
    }

    private func promptOnceIfNeeded(requested: Bool = false) {
        guard active, USBMonitor.consoleUnlocked, requested || offerOnce, once == nil, onceTask == nil,
              let identity, let purpose = onceUses.verificationTarget(requested: requested),
              let binding = bindings[purpose] else { return }
        let access = session(for: purpose)
        offerOnce = false
        let expected = token, generation = consoleGeneration
        func check() throws {
            try requireAttachment(expected)
            try requireConsole(generation)
            guard access === session(for: purpose), bindings[purpose] == binding else { throw CancellationError() }
        }
        let task = Task {
            defer { if expected == token && !Task.isCancelled { onceTask = nil; updateStatus() } }
            do {
                try await prompts.perform(interactive: true) {
                    try check()
                    let targets = KeyPurpose.allCases.filter {
                        self.enabled($0) && self.bindings[$0]?.pin == .once
                    }
                    let credential = try await self.collectPIN(.authorize(targets))
                    let deadline = ContinuousClock.now.advanced(by: CardConnection.acquisitionTimeout)
                    try await self.hardware.acquire(until: deadline)
                    defer { self.hardware.release() }
                    try check()
                    try await self.withCard(token: expected, serial: identity.pairing.serial, checking: binding, until: deadline) { card in
                        _ = try await card.signingSlot(binding)
                        try await card.checkPINAttempts(minimum: 1)
                        try check()
                        try await credential.verify(on: card)
                    }
                    try check()
                    self.once = credential
                    self.notice = nil
                    for purpose in self.onceUses.waiting { self.refresh(purpose) }
                }
            } catch {
                if expected == token && !Task.isCancelled && !(error is CancellationError) { notice = Self.display(error) }
            }
        }
        onceTask = (purpose, task)
    }

    private func collectPIN(_ operation: UserInteraction.Operation) async throws -> SealedPIN {
        let vault = try PINVault()
        let prompt = UserInteraction(operation, sealingKey: vault.publicRepresentation)
        return try await SealedPIN(vault: vault, ciphertext: prompts.request(prompt))
    }

    private func saveLoginHosts(_ edit: LoginHostEdit, key: Data, token expected: String, access: PurposeSession) async {
        guard !loginStatus.savingHosts, editSession(consoleUnlocked: USBMonitor.consoleUnlocked) == edit.session,
              let binding = bindings.login else { updateStatus(); return }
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
                try await self.signOnCard(message, scheme: binding.algorithm.defaultScheme, operation: .saveLoginHosts,
                                          token: expected, access: access, editing: edit.session)
            })
            previousLoginKey = nil
            refresh(.login)
        } catch {
            guard token == expected, access === loginSession else { return }
            loginStatus.hostSaveError = "白名单未保存 · " + Self.display(error)
        }
    }

    private func startGit(binding: KeyBinding, token expected: String, access: PurposeSession) throws {
        let helper = executable.deletingLastPathComponent().appendingPathComponent("git-ssh-sign")
        let server = try GitAgent(path: runtime.appendingPathComponent("agent.sock").path,
                                  helper: helper, key: binding.key, policy: gitApps, available: { [weak self] in
            guard let self else { return false }
            return (try? self.requireAttachment(expected, signing: access)) != nil
        }) { [weak self] message, scheme in
            guard let self else { return SSHAgentProtocol.failure }
            return await self.sign(message, scheme: scheme, operation: .gitSign, token: expected, access: access)
        }
        do {
            try Data(binding.publicKey.utf8).write(to: runtime.appendingPathComponent("active.pub"), options: .atomic)
        } catch {
            server.stop()
            throw error
        }
        gitServer = server
        updateGit()
    }

    private func startLogin(key: Data, token expected: String, access: PurposeSession) throws {
        let hosts: LoginHostList
        let loaded: LoginHostFile.Loaded
        do { loaded = try LoginHostFile.load(from: loginHostFile, key: key) }
        catch {
            // Only a validated old file may prefill the editor. A fresh
            // signature is required before this key can serve those hosts.
            guard let old = previousLoginKey, old != key,
                  let oldList = try? LoginHostFile.load(from: loginHostFile, key: old) else { throw error }
            switch oldList {
            case .active(let list, _), .pendingConfirmation(let list): loaded = .pendingConfirmation(list)
            }
        }
        switch loaded {
        case .pendingConfirmation(let draft):
            loginHostText = draft.text
            loginStatus.phase = .confirmHosts
            return
        case .active(let list, let needsConfigUpdate):
            hosts = list
            loginStatus.needsConfigUpdate = needsConfigUpdate
        }
        loginHostText = hosts.text
        guard !hosts.routes.isEmpty else {
            loginStatus.phase = .noHosts
            return
        }
        let fingerprint = LoginSettings.fingerprint(key)
        try login.start(key: key, hosts: hosts, available: { [weak self] in
            guard let self else { return false }
            return (try? self.requireAttachment(expected, signing: access)) != nil
        }, probeRejected: { [weak self] host in
            guard let self, access === self.loginSession, !Task.isCancelled else { return }
            self.loginHistory.record(.fallback, target: host)
            self.updateStatus()
        }, sign: { [weak self] request in
            guard let self else { return SSHAgentProtocol.failure }
            let remote = "\(request.username)@\(request.originalHost)"
            let result = await self.sign(request.message, scheme: request.scheme, operation: .sshLogin(remote),
                                         token: expected, access: access)
            if access === self.loginSession {
                let outcome: SigningOutcome = result == SSHAgentProtocol.failure ? .failed : .signed
                self.loginHistory.record(outcome, target: remote, fingerprint: fingerprint)
                self.updateStatus()
            }
            return result
        })
        loginStatus.phase = .ready(hostCount: hosts.routes.count)
    }

    // PIN input happens before acquiring the reader. An Always credential is
    // scoped to this call, never read from or copied to the Once grant.
    private func signOnCard(_ message: Data, scheme: String, operation: UserInteraction.Operation,
                            token expected: String, access: PurposeSession, editing session: UUID? = nil) async throws -> Data {
        try requireAttachment(expected, signing: access, editing: session)
        guard let identity, let binding = bindings[access.purpose],
              access.purpose == .git || loginStatus.ready || session != nil else { throw CancellationError() }
        let generation = consoleGeneration
        func check() throws {
            try requireAttachment(expected, signing: access, editing: session)
            if session != nil || !binding.allowsLockedUse(for: access.purpose, allowLockedLogin: loginSettings.allowLocked) {
                try requireConsole(generation)
            }
        }
        let interactive = binding.pin == .always || binding.touch != .never
        return try await prompts.perform(interactive: interactive) {
            try check()
            var entered: SealedPIN?
            if binding.pin == .always {
                entered = try await self.collectPIN(operation)
                try check()
            }
            let deadline = ContinuousClock.now.advanced(by: CardConnection.acquisitionTimeout)
            try await self.hardware.acquire(until: deadline)
            defer { self.hardware.release() }
            try check()
            let signature = try await self.withCard(token: expected, serial: identity.pairing.serial, signing: access,
                                                    editing: session, checking: binding, until: deadline) { card in
                let slot = try await card.signingSlot(binding)
                try await binding.pin.authorize(check: { minimum in
                    try await card.checkPINAttempts(minimum: minimum)
                    try check()
                }, cached: {
                    guard let cached = self.once else { throw CancellationError() }
                    try await cached.verify(on: card)
                }, entered: {
                    guard let credential = entered else { throw CancellationError() }
                    entered = nil
                    try await credential.verify(on: card)
                })
                try check()
                if binding.touch != .never && USBMonitor.consoleUnlocked {
                    let prompt = UserInteraction(operation)
                    return try await self.prompts.touching(prompt) {
                        try await slot.sign(message, scheme: scheme)
                    }
                }
                return try await slot.sign(message, scheme: scheme)
            }
            try check()
            return signature
        }
    }

    private func sign(_ message: Data, scheme: String, operation: UserInteraction.Operation,
                      token expected: String, access: PurposeSession) async -> Data {
        do {
            let signature = try await signOnCard(message, scheme: scheme, operation: operation, token: expected, access: access)
            try requireAttachment(expected, signing: access)
            notice = nil
            updateStatus()
            return SSHAgentProtocol.signed(signature, scheme: scheme)
        } catch {
            if token == expected && access === session(for: access.purpose) {
                notice = Self.display(error)
                updateStatus()
            }
            return SSHAgentProtocol.failure
        }
    }
}
