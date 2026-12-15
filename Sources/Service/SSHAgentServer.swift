import Darwin
import Foundation
import SigningShared

/// All descriptors are nonblocking. Waiting for one client or a smart card never
/// blocks the worker's control pipe, USB notifications, or another client's read.
@MainActor
final class SSHAgentServer {
    typealias Responder = @MainActor (Data) async -> Data
    private let path: String
    private let source: DispatchSourceRead
    private var clients = [Int32: AgentClient]()
    private let makeResponder: @MainActor (Int32) -> Responder
    private let idleTimeout: Int

    nonisolated static func address(for path: String) throws -> sockaddr_un {
        var address = sockaddr_un()
        let pathBytes = path.utf8CString
        guard pathBytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw POSIXError(.ENAMETOOLONG) }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: pathBytes.map { UInt8(bitPattern: $0) }) }
        return address
    }

    convenience init(path: String, respond: @escaping Responder) throws {
        try self.init(path: path, idleTimeout: 2, makeResponder: { _ in respond })
    }

    init(path: String, idleTimeout: Int, makeResponder: @escaping @MainActor (Int32) -> Responder) throws {
        self.path = path
        self.makeResponder = makeResponder
        self.idleTimeout = idleTimeout
        var address = try Self.address(for: path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw POSIXError(.EIO) }
        var bound = false
        do {
            try Self.configure(fd)
            let result = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
            }
            guard result == 0 else { throw POSIXError(.EADDRINUSE) }
            bound = true
            guard chmod(path, 0o600) == 0, listen(fd, 16) == 0 else { throw POSIXError(.EACCES) }
        } catch {
            close(fd)
            if bound { unlink(path) }
            throw error
        }
        source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .main)
        source.setCancelHandler { close(fd) }
        source.setEventHandler { [weak self] in self?.acceptClient(fd) }
        source.resume()
    }

    nonisolated static func configure(_ fd: Int32) throws {
        var yes: Int32 = 1
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0,
              setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout.size(ofValue: yes))) == 0 else {
            throw POSIXError(.EIO)
        }
    }

    private func acceptClient(_ listener: Int32) {
        guard !source.isCancelled else { return }
        let fd = accept(listener, nil, nil)
        guard fd >= 0 else { return }
        guard clients.count < 16, (try? Self.configure(fd)) != nil else { close(fd); return }
        clients[fd] = AgentClient(fd: fd, idleTimeout: idleTimeout, respond: makeResponder(fd)) { [weak self] in self?.clients[fd] = nil }
    }

    func stop() {
        guard !source.isCancelled else { return }
        source.cancel()
        unlink(path)
        for client in Array(clients.values) { client.stop() }
    }
}

@MainActor
private final class AgentClient {
    private let fd: Int32
    private let source: DispatchSourceRead
    private var input = Data()
    private var request: Task<Void, Never>?
    private let timer = DispatchSource.makeTimerSource(queue: .main)
    private let idleTimeout: Int
    private let respond: SSHAgentServer.Responder
    private let onClose: @MainActor () -> Void

    init(fd: Int32, idleTimeout: Int, respond: @escaping SSHAgentServer.Responder, onClose: @escaping @MainActor () -> Void) {
        self.fd = fd
        self.idleTimeout = idleTimeout
        self.respond = respond
        self.onClose = onClose
        source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .main)
        source.setCancelHandler { close(fd) }
        source.setEventHandler { [weak self] in self?.receive() }
        timer.setEventHandler { [weak self] in self?.stop() }
        timer.schedule(deadline: .now() + .seconds(idleTimeout))
        timer.resume()
        source.resume()
    }

    private func receive() {
        guard !source.isCancelled else { return }
        var bytes = [UInt8](repeating: 0, count: 4096)
        let n = read(fd, &bytes, bytes.count)
        if n < 0 && (errno == EAGAIN || errno == EINTR) { return }
        guard n > 0, input.count + n <= 2 * (SSHAgentProtocol.maxFrame + 4) else { stop(); return }
        input.append(contentsOf: bytes.prefix(n))
        processNext()
    }

    private func processNext() {
        guard !source.isCancelled, request == nil else { return }
        timer.schedule(deadline: .now() + .seconds(idleTimeout))
        var reader = SSHAgentProtocol.Reader(bytes: input)
        guard let n = reader.word() else { return }
        guard (1...SSHAgentProtocol.maxFrame).contains(n) else { stop(); return }
        guard reader.bytes.count >= n else { return }
        let frame = Data(reader.bytes.prefix(n))
        input.removeFirst(n + 4)
        timer.schedule(deadline: .distantFuture)
        request = Task {
            let reply = await respond(frame)
            guard !source.isCancelled else { return }
            let output = SSHAgentProtocol.field(reply)
            // Replies are small. Disconnect if the peer cannot accept its complete reply.
            let n = output.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
            guard n == output.count else { stop(); return }
            request = nil
            processNext()
        }
    }

    func stop() {
        guard !source.isCancelled else { return }
        source.cancel()
        timer.cancel()
        request?.cancel()
        request = nil
        onClose()
    }
}
