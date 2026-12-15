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
               sign: @escaping @MainActor (SSHLoginProtocol.Authentication) async -> Data) throws {
        stop()
        guard !hosts.routes.isEmpty else { return }
        do {
            try Data(("ssh-ed25519 " + key.base64EncodedString()).utf8).write(to: file, options: .atomic)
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
                            guard frame == Data([11]), available(), grants.issue(to: parent) else { return SSHAgentProtocol.failure }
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
              info.st_mode & 0o077 == 0, var address = try? SSHAgentServer.address(for: path) else { return false }
        let pub = open(runtime.appendingPathComponent("login.pub").path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW)
        guard pub >= 0 else { return false }
        let file = FileHandle(fileDescriptor: pub, closeOnDealloc: true)
        guard fstat(pub, &info) == 0, info.st_uid == getuid(), info.st_mode & S_IFMT == S_IFREG,
              info.st_mode & 0o077 == 0, info.st_size == 80,
              let data = try? file.read(upToCount: 81), data.count == 80,
              data.starts(with: "ssh-ed25519 ".utf8), let key = Data(base64Encoded: data.dropFirst(12)),
              key.count == 51, SSHAgentProtocol.ed25519(key.suffix(32)) == key,
              LoginSettings.fingerprint(key) == fingerprint else { return false }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        do { try SSHAgentServer.configure(fd) } catch { return false }
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard result == 0 || errno == EINPROGRESS else { return false }
        let deadline = DispatchTime.now().uptimeNanoseconds + 350_000_000
        func waitFor(_ event: Int32) -> Bool {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline else { return false }
            var descriptor = pollfd(fd: fd, events: Int16(event), revents: 0)
            return poll(&descriptor, 1, Int32((deadline - now) / 1_000_000)) == 1 && descriptor.revents & Int16(event) != 0
        }
        let request = SSHAgentProtocol.field(Data([11]))
        guard waitFor(POLLOUT), request.withUnsafeBytes({ write(fd, $0.baseAddress, $0.count) }) == request.count else {
            return false
        }
        let expected = SSHAgentProtocol.field(SSHLoginProtocol.identity(key))
        var response = Data()
        while response.count < expected.count {
            guard waitFor(POLLIN) else { return false }
            var buffer = [UInt8](repeating: 0, count: expected.count - response.count)
            let count = read(fd, &buffer, buffer.count)
            guard count > 0 else { return false }
            response.append(contentsOf: buffer.prefix(count))
            guard expected.starts(with: response) else { return false }
        }
        return true
    }
}
