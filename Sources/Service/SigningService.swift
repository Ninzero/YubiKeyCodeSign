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
    private var card: PIVCard?
    private var vault: PINVault?
    private var ciphertext: Data?
    private var server: SSHAgentServer?
    private var nextScan = ContinuousClock.now
    private var previousDevices: [UInt64: UInt] = [:]
    private var suppressPrompt: UInt64?
    private var pinMessage = "等待输入 PIN"
    private var lastStatus: ServiceStatus?
    private var busy = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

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
                                  serial: card?.identity.serial, fingerprint: card?.fingerprint,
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

    func revoke() {
        token = UUID().uuidString
        ciphertext = nil
        vault = nil
        server?.stop()
        server = nil
        updateGit()
        unlink(runtime.appendingPathComponent("active.pub").path)
        usb.clear()
        if let old = card { Task { await old.connection.close(error: nil) } }
        card = nil
        nextScan = .now
    }

    // Hardware operations are FIFO. Lock/removal invalidates the token immediately,
    // including across awaits inside a reconnect, a PIN check or a pending signature.
    private func acquire() async {
        if busy { await withCheckedContinuation { waiters.append($0) } }
        else { busy = true }
    }

    private func release() {
        if waiters.isEmpty { busy = false }
        else { waiters.removeFirst().resume() }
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
            guard !busy else { return }
            if let card {
                if server == nil, card.identity == pair { try requestPIN() }
                return
            }
            guard !devices.isEmpty else { status("absent", "等待插入 YubiKey"); return }
            guard let entry = USBMonitor.choose(in: devices, pairedSerial: pair?.serial) else {
                status("unavailable", "请暂时只插入要使用的 YubiKey，以确定 USB 连接。")
                return
            }
            guard ContinuousClock.now >= nextScan else { return }
            busy = true
            defer { release() }
            try usb.watch(entry)
            let expected = token
            let serial = devices[entry].flatMap { $0 == 0 ? nil : $0 } ?? (devices.count > 1 ? pair?.serial : nil)
            let found = try await PIVCard.open(trust: trust, serial: serial)
            do { try requireAttachment(expected) }
            catch { await found.connection.close(error: nil); return }
            card = found
            if found.identity == pair { try requestPIN() }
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
        guard command.token == token, let card else { return }
        do {
            try requireAttachment(command.token)
            switch command.op {
            case .lock:
                suppressPrompt = usb.entry
                pinMessage = "本次签名已锁定。"
                revoke()
                status("unavailable", pinMessage)
            case .pair:
                guard server == nil, !busy, card.identity != pair else { return }
                try FileManager.default.createDirectory(at: pairFile.deletingLastPathComponent(),
                                                       withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                try JSONEncoder().encode(card.identity).write(to: pairFile, options: .atomic)
                pair = card.identity
                suppressPrompt = nil
                pinMessage = "等待输入 PIN"
                try requestPIN()
            case .unlock:
                guard !busy, server == nil, card.identity == pair, let vault, let sealed = command.sealedPIN,
                      sealed.count <= 512, !sealed.isEmpty else { return }
                busy = true
                defer { release() }
                try await card.checkPINConditions(minimumAttempts: 1)
                try requireAttachment(command.token)
                guard USBMonitor.consoleUnlocked else { throw ServiceError("请解锁 Mac 后输入 PIN。") }
                try await vault.verify(sealed, on: card)
                try requireAttachment(command.token)
                let challenge = Data((0..<32).map { _ in UInt8.random(in: .min ... .max) })
                _ = try await card.sign(challenge)
                try requireAttachment(command.token)
                let expected = token
                server = try SSHAgentServer(path: runtime.appendingPathComponent("agent.sock").path) { [weak self] frame in
                    guard let self else { return SSHAgentProtocol.failure }
                    return await self.respond(frame, token: expected)
                }
                try Data(card.identity.publicKey.utf8).write(to: runtime.appendingPathComponent("active.pub"), options: .atomic)
                ciphertext = sealed
                updateGit()
                status("ready", "YubiKey 可签名")
            case .refresh, .enableGit, .disableGit: break
            }
        } catch { if token == command.token { fail(error, manual: true) } }
    }

    private func respond(_ frame: Data, token expected: String) async -> Data {
        guard let original = card, server != nil, (try? requireAttachment(expected)) != nil,
              let request = SSHAgentProtocol.request(frame, key: original.sshKey) else { return SSHAgentProtocol.failure }
        switch request {
        case .identities: return SSHAgentProtocol.identity(original.sshKey)
        case .sign(let message):
            await acquire()
            defer { release() }
            do {
                try requireAttachment(expected)
                guard let card, card.identity == pair, server != nil else { throw ServiceError("本次连接已结束。") }
                let signature: Data
                do { signature = try await card.sign(message) }
                catch { signature = try await recover(message, previous: card, token: expected) }
                try requireAttachment(expected)
                return SSHAgentProtocol.signed(signature)
            } catch {
                if token == expected && !Task.isCancelled { fail(error, manual: true) }
                return SSHAgentProtocol.failure
            }
        }
    }

    private func recover(_ message: Data, previous: PIVCard, token expected: String) async throws -> Data {
        try requireAttachment(expected)
        await previous.connection.close(error: nil)
        let deadline = ContinuousClock.now.advanced(by: .seconds(8))
        let fresh: PIVCard
        while true {
            try requireAttachment(expected)
            do {
                fresh = try await PIVCard.open(trust: trust, serial: previous.identity.serial, expected: previous.identity)
                break
            } catch is ReaderNotReady where ContinuousClock.now < deadline {
                try await Task.sleep(for: .milliseconds(250))
            }
        }
        do { try requireAttachment(expected) }
        catch { await fresh.connection.close(error: nil); throw error }
        card = fresh
        return try await fresh.signAfterReset(message, checkAttachment: { try self.requireAttachment(expected) }) {
            guard let vault, let ciphertext else { throw ServiceError("本次 PIN 授权已失效。") }
            try await vault.verify(ciphertext, on: fresh)
        }
    }
}
