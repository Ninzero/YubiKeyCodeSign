import Darwin
import Foundation
import SigningShared
import YubiKit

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
    private var nextScan = ContinuousClock.now
    private var previousDevices: [UInt64: UInt] = [:]
    private var suppressPrompt: UInt64?
    private var pinMessage = "等待输入 PIN"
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
        unlink(runtime.appendingPathComponent("agent.sock").path)
        unlink(runtime.appendingPathComponent("active.pub").path)
        updateGit()
        usb.onRemoval = { [weak self] in self?.revoke() }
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
                                  gitError: gitError)
        guard event != lastStatus else { return }
        lastStatus = event
        Self.emit(event)
    }

    private func requireAttachment(_ expected: String) throws {
        guard expected == token, getppid() == parent, usb.present, !Task.isCancelled else {
            throw ServiceError("本次连接已结束。")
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

    private func withCard<T>(token expected: String, serial: UInt?,
                             until deadline: ContinuousClock.Instant = .now.advanced(by: CardConnection.acquisitionTimeout),
                             _ operation: @MainActor (PIVCard) async throws -> T) async throws -> T {
        try await PIVCard.withCard(trust: trust, serial: serial, expected: identity, until: deadline,
                                   checkAttachment: { try self.requireAttachment(expected) }, perform: operation)
    }

    private func requestPIN() throws {
        if vault == nil { vault = try PINVault() }
        let prompt = suppressPrompt != usb.entry && USBMonitor.consoleUnlocked
        if prompt { suppressPrompt = usb.entry }
        status("pin", pinMessage, prompt: prompt)
    }

    private func fail(_ error: Error, manual: Bool = false) {
        if manual { suppressPrompt = usb.entry }
        pinMessage = Self.display(error)
        revoke()
        status("unavailable", pinMessage)
        if !manual { nextScan = .now.advanced(by: .seconds(4)) }
    }

    static func display(_ error: Error) -> String {
        if let e = error as? ServiceError { return e.localizedDescription }
        if let e = error as? ReaderNotReady { return e.localizedDescription }
        if let e = error as? PIVSessionError, let sw = e.responseStatus {
            if sw.status == .referencedDataNotFound { return "9E 或所需设备凭据不存在。" }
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
                    pinMessage = "等待输入 PIN"
                }
            }
            if let identity {
                if server == nil, identity.pairing == pair { try requestPIN() }
                return
            }
            guard !devices.isEmpty else { status("absent", "等待插入 YubiKey"); return }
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
            else { status("candidate", "发现可配对的 9E 签名密钥") }
        } catch { fail(error) }
    }

    func control(_ command: Control) async {
        if command.op == .enableGit || command.op == .disableGit {
            gitEnabled = command.op == .enableGit
            updateGit()
            if let lastStatus { status(lastStatus.state, lastStatus.message) }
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
            case .lock:
                suppressPrompt = usb.entry
                pinMessage = "本次签名已锁定。"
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
                pinMessage = "等待输入 PIN"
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
                status("ready", "YubiKey 可签名")
            case .refresh, .enableGit, .disableGit: break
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

    private func respond(_ frame: Data, token expected: String) async -> Data {
        guard let identity, identity.pairing == pair, server != nil, (try? requireAttachment(expected)) != nil,
              let request = SSHAgentProtocol.request(frame, key: identity.sshKey) else { return SSHAgentProtocol.failure }
        switch request {
        case .identities: return SSHAgentProtocol.identity(identity.sshKey)
        case .sign(let message):
            let deadline = ContinuousClock.now.advanced(by: CardConnection.acquisitionTimeout)
            do {
                try await hardware.acquire(until: deadline)
                defer { hardware.release() }
                try requireAttachment(expected)
                let signature = try await withCard(token: expected, serial: identity.pairing.serial, until: deadline) { card in
                    try await card.signAfterReset(message, checkAttachment: { try self.requireAttachment(expected) }) {
                        guard let vault = self.vault, let ciphertext = self.ciphertext else { throw ServiceError("本次 PIN 授权已失效。") }
                        try await vault.verify(ciphertext, on: card)
                    }
                }
                try requireAttachment(expected)
                status("ready", "YubiKey 可签名")
                return SSHAgentProtocol.signed(signature)
            } catch is ReaderNotReady {
                if token == expected { status("ready", "读卡器暂不可用，本次签名授权仍有效。") }
                return SSHAgentProtocol.failure
            } catch {
                if token == expected && !Task.isCancelled { fail(error, manual: true) }
                return SSHAgentProtocol.failure
            }
        }
    }
}
