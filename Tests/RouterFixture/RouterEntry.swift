import GitRouter
import Foundation

@main
struct RouterEntry {
    static func main() throws {
        let executable = URL(fileURLWithPath: CommandLine.arguments[0])
        // A signed, temporary .app can exercise a real app → Git → helper chain.
        if executable.lastPathComponent == "GitClient" {
            let git = Process()
            var args = Array(CommandLine.arguments.dropFirst())
            if args.first == "--launch", args.count > 1 {
                args.removeFirst()
                git.executableURL = URL(fileURLWithPath: args.removeFirst())
            } else {
                git.executableURL = URL(fileURLWithPath: "/usr/bin/git")
            }
            git.arguments = args
            try git.run()
            git.waitUntilExit()
            exit(git.terminationStatus)
        }
        if executable.lastPathComponent == "fallback" {
            if CommandLine.arguments.contains("sign") {
                let path = executable.deletingLastPathComponent().appendingPathComponent("fallback.calls").path
                let fd = open(path, O_CREAT | O_APPEND | O_WRONLY, 0o600)
                guard fd >= 0 else { exit(1) }
                let log = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                try log.write(contentsOf: Data(((ProcessInfo.processInfo.environment["SSH_AUTH_SOCK"] ?? "") + "\n").utf8))
                try log.close()
            }
            execv("/usr/bin/ssh-keygen", CommandLine.unsafeArgv)
            exit(1)
        }
        let env = ProcessInfo.processInfo.environment
        guard let runtime = env["ROUTER_TEST_RUNTIME"], let home = env["HOME"] else { exit(2) }
        do {
            try GitSigner.run(Array(CommandLine.arguments.dropFirst()),
                              history: .init(home: URL(fileURLWithPath: home), runtime: URL(fileURLWithPath: runtime)))
        } catch {
            FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
            exit(1)
        }
    }
}
