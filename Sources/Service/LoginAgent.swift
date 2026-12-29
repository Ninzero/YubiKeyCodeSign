import Darwin
import Foundation
import SigningShared

/// Identify a local peer without reading its arguments or environment.
/// Include process creation time so PID reuse cannot inherit a probe.
struct LoginProcess: Hashable {
    let pid: pid_t
    let parent: pid_t
    let path: String
    private let seconds: UInt64
    private let microseconds: UInt64

    init?(pid: pid_t) {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout.size(ofValue: info))
        var buffer = [UInt8](repeating: 0, count: 4096)
        guard pid > 0, proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
              info.pbi_uid == getuid(), info.pbi_pid == UInt32(pid),
              proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return nil }
        self.pid = pid
        parent = pid_t(info.pbi_ppid)
        path = String(decoding: buffer.prefix { $0 != 0 }, as: UTF8.self)
        seconds = info.pbi_start_tvsec
        microseconds = info.pbi_start_tvusec
    }

    static func peer(_ fd: Int32) -> Self? {
        var pid: pid_t = 0
        var size = socklen_t(MemoryLayout.size(ofValue: pid))
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) == 0 else { return nil }
        return Self(pid: pid)
    }
}

/// One instance per host and authorization. Match exec replaces its shell
/// with the probe, making the requesting ssh process its direct parent.
@MainActor
private final class LoginGrants {
    private var pending: [LoginProcess: ContinuousClock.Instant] = [:]

    func issue(to client: LoginProcess) -> Bool {
        let now = ContinuousClock.now
        pending = pending.filter { $0.value > now }
        guard pending.count < 128 || pending[client] != nil else { return false }
        pending[client] = now.advanced(by: .seconds(60))
        return true
    }

    func consume(_ client: LoginProcess) -> Bool {
        guard let deadline = pending.removeValue(forKey: client) else { return false }
        return deadline > .now
    }
}

/// A second, revocable endpoint. Nothing here contacts the user's other agent.
@MainActor
final class LoginAgent {
    private let runtime: URL
    private let probePath: String?
    private let clientPath: String
    private var servers: [SSHAgentServer] = []
    private var file: URL { runtime.appendingPathComponent("login.pub") }

    // The caller owns agent.lock before initializing or cleaning up endpoints.
    init(runtime: URL, probePath: String? = nil, clientPath: String = "/usr/bin/ssh") {
        self.runtime = runtime
        self.probePath = probePath ?? LoginProcess(pid: getpid())?.path
        self.clientPath = clientPath
        unlink(file.path)
        unlink(runtime.appendingPathComponent("login.sock").path)
        // Remove listeners left behind by a crashed instance, including removed hosts.
        for name in (try? FileManager.default.contentsOfDirectory(atPath: runtime.path)) ?? []
            where name.hasPrefix("login-") && name.hasSuffix(".sock")
            && LoginHostList.Route.validID(String(name.dropFirst(6).dropLast(5))) {
            unlink(runtime.appendingPathComponent(name).path)
        }
    }

    func stop() {
        for server in servers { server.stop() }
        servers.removeAll()
        unlink(file.path)
    }

    func start(key: Data, hosts: LoginHostList, available: @escaping @MainActor () -> Bool,
               probeRejected: @escaping @MainActor (String) -> Void = { _ in },
               sign: @escaping @MainActor (SSHLoginProtocol.Authentication) async -> Data) throws {
        stop()
        guard !hosts.routes.isEmpty else { return }
        do {
            guard let identity = SSHKey(blob: key) else { throw ServiceError("登录公钥格式无效。") }
            try Data(identity.line.utf8).write(to: file, options: .atomic)
            guard chmod(file.path, 0o600) == 0 else { throw POSIXError(.EACCES) }
            // session-bind has no hostname. Only the ssh process that ran the
            // matching probe may use this route, once, for a direct connection.
            for route in hosts.routes {
                let socket = runtime.appendingPathComponent("login-\(route.id).sock")
                let grants = LoginGrants()
                let server = try SSHAgentServer(path: socket.path, idleTimeout: 30) { [probePath, clientPath] fd in
                    let denied: SSHAgentServer.Responder = { _ in SSHAgentProtocol.failure }
                    guard let peer = LoginProcess.peer(fd) else { return denied }
                    if peer.path == probePath {
                        guard let parent = LoginProcess(pid: peer.parent), parent.path == clientPath else { return denied }
                        return { frame in
                            guard frame == Data([11]) else { return SSHAgentProtocol.failure }
                            // A rejected Match exec probe leaves OpenSSH on its original configuration.
                            // A later refusal on the signing connection is not a fallback.
                            guard available(), grants.issue(to: parent) else {
                                probeRejected(route.host)
                                return SSHAgentProtocol.failure
                            }
                            return SSHLoginProtocol.identity(key)
                        }
                    }
                    guard peer.path == clientPath, grants.consume(peer) else { return denied }
                    var client = SSHLoginProtocol(key: key, originalHost: route.host)
                    return { frame in
                        guard available() else { return SSHAgentProtocol.failure }
                        switch client.request(frame) {
                        case .reply(let reply): return reply
                        case .sign(let request): return await sign(request)
                        }
                    }
                }
                servers.append(server)
            }
        } catch {
            stop()
            throw error
        }
    }

    /// Used by Match exec. A socket inode can survive a crash. Ask for the
    /// identity with a short deadline, without touching the reader or PIN.
    nonisolated static func ready(in runtime: URL, fingerprint: String, route: String) -> Bool {
        guard LoginHostList.Route.validID(route) else { return false }
        let path = runtime.appendingPathComponent("login-\(route).sock").path
        var info = stat()
        guard LoginSettings.validFingerprint(fingerprint), SigningHistory.isPrivateDirectory(runtime),
              lstat(path, &info) == 0, info.st_uid == getuid(), info.st_mode & S_IFMT == S_IFSOCK,
              info.st_mode & 0o077 == 0 else { return false }
        let pub = open(runtime.appendingPathComponent("login.pub").path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW)
        guard pub >= 0 else { return false }
        let file = FileHandle(fileDescriptor: pub, closeOnDealloc: true)
        guard fstat(pub, &info) == 0, info.st_uid == getuid(), info.st_mode & S_IFMT == S_IFREG,
              info.st_mode & 0o077 == 0, (1...1024).contains(info.st_size),
              let data = try? file.read(upToCount: 1025), data.count == info.st_size,
              let line = String(data: data, encoding: .utf8),
              let identity = SSHKey(line: line), identity.line == line,
              LoginSettings.fingerprint(identity.blob) == fingerprint else { return false }

        return SSHAgentSocket.identities(at: path) == SSHLoginProtocol.identity(identity.blob)
    }
}
