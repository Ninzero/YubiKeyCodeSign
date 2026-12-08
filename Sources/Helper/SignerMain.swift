import GitRouter
import SigningShared
import Darwin
import Foundation

@main
struct SignerMain {
    static func main() {
        do {
            try GitSigner.run(Array(CommandLine.arguments.dropFirst()), runtime: SigningHistory.runtime,
                              fallback: "/Applications/1Password.app/Contents/MacOS/op-ssh-sign")
        } catch {
            FileHandle.standardError.write(Data("Git 签名失败：\(error.localizedDescription)\n".utf8))
            exit(1)
        }
    }
}
