import CoreGraphics
import Foundation
import IOKit
import SigningShared

@MainActor
final class USBMonitor {
    static let shared = USBMonitor()
    private var port: IONotificationPortRef?
    private var interest: io_object_t = 0
    private(set) var entry: UInt64?
    private var removed = false
    var onRemoval: (() -> Void)?

    static var consoleUnlocked: Bool {
        guard let session = CGSessionCopyCurrentDictionary() as? [String: Any],
              session["kCGSSessionOnConsoleKey"] as? Bool == true else { return false }
        return session["CGSSessionScreenIsLocked"] as? Bool != true
    }

    static func devices() throws -> [UInt64: UInt] {
        var iterator: io_iterator_t = 0
        guard IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOUSBHostDevice"), &iterator) == KERN_SUCCESS else {
            throw ServiceError("无法读取 USB 设备列表。")
        }
        defer { IOObjectRelease(iterator) }
        var result: [UInt64: UInt] = [:]
        while true {
            let service = IOIteratorNext(iterator)
            guard service != 0 else { break }
            defer { IOObjectRelease(service) }
            func property(_ key: String) -> Any? {
                IORegistryEntryCreateCFProperty(service, key as CFString, nil, 0)?.takeRetainedValue()
            }
            guard (property("idVendor") as? NSNumber)?.intValue == 0x1050 else { continue }
            var id: UInt64 = 0
            guard IORegistryEntryGetRegistryEntryID(service, &id) == KERN_SUCCESS, id != 0 else {
                throw ServiceError("无法确定 USB 设备实例。")
            }
            result[id] = (property("USB Serial Number") as? String).flatMap(UInt.init) ?? 0
        }
        return result
    }

    static func choose(in devices: [UInt64: UInt], pairedSerial: UInt?) -> UInt64? {
        if devices.count == 1 { return devices.keys.first }
        guard let pairedSerial else { return nil }
        let matches = devices.filter { $0.value == pairedSerial }
        if matches.count == 1 { return matches.keys.first }
        let unknown = devices.filter { $0.value == 0 }
        return matches.isEmpty && unknown.count == 1 ? unknown.keys.first : nil
    }

    var present: Bool {
        guard let entry, !removed else { return false }
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IORegistryEntryIDMatching(entry))
        guard service != 0 else { return false }
        IOObjectRelease(service)
        return true
    }

    func watch(_ id: UInt64) throws {
        clear()
        let error = ServiceError("无法监听此 USB 连接。")
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IORegistryEntryIDMatching(id))
        guard service != 0 else { throw error }
        defer { IOObjectRelease(service) }
        guard let port = IONotificationPortCreate(kIOMainPortDefault) else { throw error }
        self.port = port
        entry = id
        removed = false
        IONotificationPortSetDispatchQueue(port, .main)
        let result = IOServiceAddInterestNotification(port, service, kIOGeneralInterest, { context, _, message, _ in
            // IOMessage.h defines kIOMessageServiceIsTerminated as iokit_common_msg(0x010).
            guard message == 0xe0000010 else { return }
            let terminated = UInt64(UInt(bitPattern: context))
            MainActor.assumeIsolated {
                let monitor = USBMonitor.shared
                if monitor.entry == terminated {
                    monitor.removed = true
                    // Tear down the notification port after its delivery callback returns.
                    Task { @MainActor in
                        if monitor.entry == terminated && monitor.removed { monitor.onRemoval?() }
                    }
                }
            }
        }, UnsafeMutableRawPointer(bitPattern: UInt(id)), &interest)
        guard result == KERN_SUCCESS, present else { clear(); throw error }
    }

    func clear() {
        entry = nil
        if interest != 0 { IOObjectRelease(interest); interest = 0 }
        if let port { IONotificationPortDestroy(port); self.port = nil }
    }
}
