import Darwin
import Foundation
import SigningShared

func executeSigner(_ program: URL, arguments: [String]) throws -> Never {
    let argv = ([program.path] + arguments).map { strdup($0) } + [nil]
    defer { for pointer in argv { free(pointer) } }
    argv.withUnsafeBufferPointer { _ = execv(program.path, $0.baseAddress!) }
    throw ServiceError("无法启动 \(program.path)：\(String(cString: strerror(errno)))")
}

struct SSHFallback {
    let program: String

    init() throws {
        let executable = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
        let settings = try GitSigningSettings(excluding: GitSigningConfiguration.include(for: executable))
        // Older releases instructed users to directly configure this binary. Such
        // configurations never recorded a prior signer and used 1Password.
        if GitSigningSettings.isAppSigner(settings.program, executable: executable) {
            program = "/Applications/1Password.app/Contents/MacOS/op-ssh-sign"
        } else {
            program = settings.program
        }
    }

    func run(_ args: [String]) throws -> Never {
        let url = try GitSigningSettings.programURL(program)
        setenv("YKSIGN_SSH_HANDOFF", "1", 1)
        try executeSigner(url, arguments: args)
    }
}
