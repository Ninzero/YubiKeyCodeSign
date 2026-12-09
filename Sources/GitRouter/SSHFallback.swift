import Darwin
import Foundation
import SigningShared

// Git splits defaultKeyCommand into arguments with quotes and backslash escapes.
// Shell expansion and pipelines are not part of this interface.
private func commandArguments(_ value: String) throws -> [String] {
    var words: [String] = [], word = ""
    var quote: Character?, escaped = false, started = false
    for c in value {
        if escaped { word.append(c); escaped = false }
        else if c == "\\", quote != "'" { escaped = true }
        else if let open = quote {
            if c == open { quote = nil } else { word.append(c) }
        } else if c == "'" || c == "\"" { quote = c }
        else if c.isWhitespace {
            if started { words.append(word); word = ""; started = false }
            continue
        } else { word.append(c) }
        started = true
    }
    guard !escaped, quote == nil else { throw ServiceError("gpg.ssh.defaultKeyCommand 的引号或转义无效。") }
    if started { words.append(word) }
    return words
}

private func originalKey(_ settings: GitSigningSettings) throws -> String {
    if let key = settings.key, !key.isEmpty { return key }
    guard let command = settings.defaultKeyCommand else { throw ServiceError("原 SSH 配置未指定签名密钥。") }
    let args = try commandArguments(command)
    guard let name = args.first else { throw ServiceError("原 SSH 选钥命令为空。") }
    let process = Process(), output = Pipe()
    process.executableURL = try GitSigningSettings.programURL(name)
    process.arguments = Array(args.dropFirst())
    process.standardInput = FileHandle.nullDevice
    process.standardOutput = output
    try process.run()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    guard process.terminationStatus == 0,
          let first = String(decoding: data, as: UTF8.self).split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false).first,
          first.hasPrefix("key::") || first.hasPrefix("ssh-") else { throw ServiceError("原 SSH 选钥命令没有返回公钥。") }
    return String(first)
}

func executeSigner(_ program: URL, arguments: [String]) throws -> Never {
    let argv = ([program.path] + arguments).map { strdup($0) } + [nil]
    defer { for pointer in argv { free(pointer) } }
    argv.withUnsafeBufferPointer { _ = execv(program.path, $0.baseAddress!) }
    throw ServiceError("无法启动 \(program.path)：\(String(cString: strerror(errno)))")
}

private func runWithPublicKey(_ key: String, program: URL, arguments: [String], keyIndex: Int) throws -> Int32 {
    var pattern = Array(FileManager.default.temporaryDirectory.appendingPathComponent("yksign-key.XXXXXXXX").path.utf8CString)
    let fd = mkstemp(&pattern)
    guard fd >= 0 else { throw POSIXError(.EIO) }
    let path = pattern.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
    defer { unlink(path) }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    try file.write(contentsOf: Data((key + "\n").utf8))
    try file.close()
    var args = arguments
    args[keyIndex] = path
    if !args.contains("-U") { args.insert("-U", at: keyIndex + 1) }
    let process = Process()
    process.executableURL = program
    process.arguments = args
    try process.run()
    process.waitUntilExit()
    return process.terminationReason == .exit ? process.terminationStatus : 128 + process.terminationStatus
}

struct SSHFallback {
    let settings: GitSigningSettings
    let legacy: Bool

    init(profile: URL) throws {
        settings = try GitSigningSettings(excluding: profile)
        legacy = GitSigningSettings.isAppSigner(settings.program, executable: URL(fileURLWithPath: CommandLine.arguments[0]))
    }

    func run(_ args: [String], replaceKeyAt index: Int?) throws -> Never {
        // Older releases instructed users to directly configure this binary. Such
        // configurations never recorded a prior signer and used 1Password.
        let program = legacy ? "/Applications/1Password.app/Contents/MacOS/op-ssh-sign" : settings.program
        let url = try GitSigningSettings.programURL(program)
        var arguments = args
        setenv("YKSIGN_SSH_HANDOFF", "1", 1)
        if let index, !legacy {
            let key = try originalKey(settings)
            if key.hasPrefix("key::") || key.hasPrefix("ssh-") {
                let literal = key.hasPrefix("key::") ? String(key.dropFirst(5)) : key
                exit(try runWithPublicKey(literal, program: url, arguments: args, keyIndex: index))
            }
            arguments[index] = GitSigningSettings.expandedPath(key)
        }
        try executeSigner(url, arguments: arguments)
    }
}
