import GitRouter
import Foundation

@main
struct RouterEntry {
    static func main() throws {
        let executable = URL(fileURLWithPath: CommandLine.arguments[0])
        if executable.lastPathComponent == "fallback" {
            let path = executable.deletingLastPathComponent().appendingPathComponent("fallback.calls").path
            let fd = open(path, O_CREAT | O_APPEND | O_WRONLY, 0o600)
            guard fd >= 0 else { exit(1) }
            let log = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            try log.write(contentsOf: Data(((ProcessInfo.processInfo.environment["SSH_AUTH_SOCK"] ?? "") + "\n").utf8))
            try log.close()
            execv("/usr/bin/ssh-keygen", CommandLine.unsafeArgv)
            exit(1)
        }
        let args = Array(CommandLine.arguments.dropFirst())
        try GitSigner.run(Array(args.dropFirst(2)),
                          runtime: URL(fileURLWithPath: args[0], isDirectory: true),
                          fallback: args[1])
    }
}
