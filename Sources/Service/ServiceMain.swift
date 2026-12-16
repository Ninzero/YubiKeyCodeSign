import Darwin
import Foundation
import Security
import SigningShared
import YubiKit

@main
enum ServiceMain {
    @MainActor static func main() async {
        signal(SIGPIPE, SIG_IGN)
        umask(0o077)
        let args = CommandLine.arguments
        if args.dropFirst().first == "--login-ready" {
            guard args.count == 4, LoginAgent.ready(in: SigningHistory.runtime, fingerprint: args[2], route: args[3]) else {
                exit(1)
            }
            return
        }
        var limit = rlimit(rlim_cur: 0, rlim_max: 0)
        guard setrlimit(RLIMIT_CORE, &limit) == 0 else { exit(1) }
        Logs.configure(logLevel: .critical)
        do {
            let executable = URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL.resolvingSymlinksInPath()
            let resources = executable.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Resources")
            let trust = try DeviceTrust(resources: resources)
            guard let task = SecTaskCreateFromSelf(nil),
                  SecTaskCopyValueForEntitlement(task, "com.apple.security.smartcard" as CFString, nil) as? Bool == true else {
                throw ServiceError("签名服务缺少 macOS 智能卡访问权限，请使用完整安装包。")
            }
            if Array(args.dropFirst()) == ["--bundle-check"] {
                print("Native signing service verified its smart-card entitlement and pinned trust anchors.")
                return
            }
            if Array(args.dropFirst()) == ["--inspect"] {
                let devices = try USBMonitor.devices()
                guard devices.count == 1, let (entry, serial) = devices.first else {
                    throw ServiceError("请连接一把要检查的 YubiKey。")
                }
                let usb = USBMonitor.shared
                try usb.watch(entry)
                defer { usb.clear() }
                let inspection = try await PIVCard.withCard(trust: trust, serial: serial == 0 ? nil : serial,
                    until: .now.advanced(by: CardConnection.acquisitionTimeout), checkAttachment: {
                        guard usb.present else { throw ReaderNotReady() }
                    }) { card in
                        var details = ["已验证设备证书和 SCP11b 通道。"]
                        for slot in [KeySlot.git, .login] {
                            do {
                                let key = try await card.signingSlot(slot).sshKey
                                details.append("\(slot.rawValue) \(LoginSettings.fingerprint(key))")
                            } catch let error as SlotError { details.append(error.localizedDescription) }
                        }
                        let device = card.identity.pairing
                        return ServiceStatus("inspect", message: details.joined(separator: " "),
                                             serial: device.serial, certificate: device.certificate)
                    }
                SigningService.emit(inspection)
                return
            }
            let gitEnabled = args.count == 4 && args.last == "--manage-git"
            guard (args.count == 3 || gitEnabled), args[1] == "--parent", let parent = pid_t(args[2]), parent == getppid() else {
                throw ServiceError("需要从菜单栏程序启动。")
            }
            let service = try SigningService(parent: parent, trust: trust, executable: executable, gitEnabled: gitEnabled)
            let monitor = Task {
                while !Task.isCancelled {
                    await service.scan()
                    try await Task.sleep(for: .milliseconds(500))
                }
            }
            defer { monitor.cancel(); service.revoke() }
            var frame = Data()
            for try await byte in FileHandle.standardInput.bytes {
                if byte == 10 {
                    let command = try JSONDecoder().decode(Control.self, from: frame)
                    frame.removeAll(keepingCapacity: true) // ciphertext and public control fields only
                    // Keep reading lock/EOF while a previous smart-card operation is suspended.
                    Task { await service.control(command) }
                } else {
                    guard frame.count < Control.maxFrame else { throw ServiceError("控制消息过长。") }
                    frame.append(byte)
                }
            }
        } catch {
            SigningService.emit(ServiceStatus("error", message: SigningService.display(error)))
            exit(1)
        }
    }
}
