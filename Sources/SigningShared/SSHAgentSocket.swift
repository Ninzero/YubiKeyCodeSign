import Darwin
import Foundation

package enum SSHAgentSocket {
    package static func address(for path: String) throws -> sockaddr_un {
        var address = sockaddr_un()
        let pathBytes = path.utf8CString
        guard pathBytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw POSIXError(.ENAMETOOLONG) }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: pathBytes.map { UInt8(bitPattern: $0) }) }
        return address
    }

    package static func configure(_ fd: Int32) throws {
        var yes: Int32 = 1
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0,
              setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout.size(ofValue: yes))) == 0 else {
            throw POSIXError(.EIO)
        }
    }

    /// One read-only SSH_AGENTC_REQUEST_IDENTITIES. A stalled agent must
    /// not hang Git or Match exec. The deadline applies only to this probe,
    /// never to a signature, which can involve a PIN prompt or touch.
    package static func identities(at path: String) -> Data? {
        guard var address = try? address(for: path) else { return nil }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        do { try configure(fd) } catch { return nil }
        let deadline = DispatchTime.now().uptimeNanoseconds + 350_000_000
        func waitFor(_ event: Int32) -> Bool {
            let now = DispatchTime.now().uptimeNanoseconds
            guard now < deadline else { return false }
            var descriptor = pollfd(fd: fd, events: Int16(event), revents: 0)
            return poll(&descriptor, 1, Int32((deadline - now) / 1_000_000)) == 1 && descriptor.revents & Int16(event) != 0
        }
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard result == 0 || errno == EINPROGRESS else { return nil }
        let request = SSHWire.field(Data([11]))
        guard waitFor(POLLOUT), request.withUnsafeBytes({ write(fd, $0.baseAddress, $0.count) }) == request.count else {
            return nil
        }
        func receive(_ count: Int) -> Data? {
            var bytes = Data(count: count)
            let complete = bytes.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
                var offset = 0
                while offset < count {
                    guard waitFor(POLLIN) else { return false }
                    let n = read(fd, buffer.baseAddress?.advanced(by: offset), count - offset)
                    guard n > 0 else { return false }
                    offset += n
                }
                return true
            }
            return complete ? bytes : nil
        }
        guard let header = receive(4) else { return nil }
        var reader = SSHWire.Reader(bytes: header)
        guard let count = reader.word(), (1...16_384).contains(count) else { return nil }
        return receive(count)
    }
}
