import Foundation
import SigningShared

/// The authenticated security domain and serial identify the device across key rotations.
struct PairedDevice: Codable, Equatable, Sendable {
    let serial: UInt
    let certificate: String
}

struct Pairing: Codable, Equatable, Sendable {
    let device: PairedDevice
    let bindings: KeyBindings

    init(device: PairedDevice, bindings: KeyBindings = .init()) {
        self.device = device
        self.bindings = bindings
    }

    private enum CodingKeys: CodingKey { case device, bindings }
    private enum PreviousKeys: CodingKey { case git, login }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        let old = try decoder.container(keyedBy: PreviousKeys.self)
        device = try fields.decode(PairedDevice.self, forKey: .device)
        if fields.contains(.bindings) {
            guard old.allKeys.isEmpty else {
                throw DecodingError.dataCorruptedError(forKey: .bindings, in: fields, debugDescription: "配对记录格式冲突")
            }
            bindings = try fields.decode(KeyBindings.self, forKey: .bindings)
            return
        }
        // Only explicit bindings in the new format may share a key. Old
        // versions rejected duplicates and never accepted other policies.
        let git = try old.decodeIfPresent(Data.self, forKey: .git)
        let login = try old.decodeIfPresent(Data.self, forKey: .login)
        guard git == nil || git != login else {
            throw DecodingError.dataCorruptedError(forKey: .login, in: old, debugDescription: "旧版配对记录重复")
        }
        bindings = KeyBindings(git: Self.legacy(git, in: .cardAuth), login: Self.legacy(login, in: .authentication))
    }

    private static func legacy(_ key: Data?, in slot: PIVSlot) -> KeyBinding? {
        guard let key, let binding = KeyBinding(slot: slot, key: key, pin: .once, touch: .never),
              binding.algorithm == .ed25519 else { return nil }
        return binding
    }

    static func load(from file: URL) -> Self? {
        guard let data = try? Data(contentsOf: file) else { return nil }
        let decoder = JSONDecoder()

        // Older releases kept the 9E public key in the device record and a
        // snapshot of that whole record alongside 9A. Import only matching
        // records. The next explicit pairing writes the new format atomically.
        struct LegacyDevice: Decodable, Equatable {
            enum CodingKeys: CodingKey { case serial, certificate, `public` }
            let serial: UInt
            let certificate: String
            let `public`: String
        }
        struct LegacyLogin: Decodable {
            let device: LegacyDevice
            let key: Data
        }
        // Identify the layout before parsing any keys. A broken newer record
        // must never reactivate a stale device or its paired-login sidecar.
        enum Record: Decodable {
            case paired(Pairing), legacy(LegacyDevice)

            init(from decoder: Decoder) throws {
                let original = try decoder.container(keyedBy: LegacyDevice.CodingKeys.self)
                if original.allKeys.isEmpty {
                    self = .paired(try Pairing(from: decoder))
                    return
                }
                let current = try decoder.container(keyedBy: Pairing.CodingKeys.self)
                let previous = try decoder.container(keyedBy: PreviousKeys.self)
                guard current.allKeys.isEmpty, previous.allKeys.isEmpty else {
                    throw DecodingError.dataCorruptedError(forKey: .public, in: original, debugDescription: "配对记录格式冲突")
                }
                self = .legacy(try LegacyDevice(from: decoder))
            }
        }
        let old: LegacyDevice
        switch try? decoder.decode(Record.self, from: data) {
        case .paired(let record): return record
        case .legacy(let record): old = record
        case nil: return nil
        }
        var bindings = KeyBindings()
        if old.public.hasPrefix("ssh-ed25519 ") {
            bindings.git = legacy(Data(base64Encoded: String(old.public.dropFirst("ssh-ed25519 ".count))), in: .cardAuth)
        }
        let loginFile = file.deletingLastPathComponent().appendingPathComponent("paired-login.json")
        if let data = try? Data(contentsOf: loginFile),
           let login = try? decoder.decode(LegacyLogin.self, from: data),
           login.device == old, login.key != bindings.git?.key {
            bindings.login = legacy(login.key, in: .authentication)
        }
        return Self(device: PairedDevice(serial: old.serial, certificate: old.certificate), bindings: bindings)
    }

    func save(to file: URL) throws {
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(),
                                                withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try JSONEncoder().encode(self).write(to: file, options: .atomic)
    }
}
