import Darwin
import Foundation

/// Identify a local peer without reading its arguments or environment.
/// Include process creation time so PID reuse cannot inherit a probe.
struct AgentProcess: Hashable {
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

/// One instance per route. A new session or policy discards all pending grants.
@MainActor
final class AgentGrants {
    private var pending: [AgentProcess: ContinuousClock.Instant] = [:]

    func issue(to client: AgentProcess) -> Bool {
        let now = ContinuousClock.now
        pending = pending.filter { $0.value > now }
        guard pending.count < 128 || pending[client] != nil else { return false }
        pending[client] = now.advanced(by: .seconds(60))
        return true
    }

    func consume(_ client: AgentProcess) -> Bool {
        guard let deadline = pending.removeValue(forKey: client) else { return false }
        return deadline > .now
    }
}
