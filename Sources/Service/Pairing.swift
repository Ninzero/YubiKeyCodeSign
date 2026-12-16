import Foundation
import SigningShared

/// The authenticated security domain and serial identify the device across key rotations.
struct PairedDevice: Codable, Equatable, Sendable {
    let serial: UInt
    let certificate: String
}

struct Pairing: Codable, Equatable {
    let device: PairedDevice
    private var git: Data?
    private var login: Data?

    init(device: PairedDevice) { self.device = device }

    subscript(slot: KeySlot) -> Data? { slot == .git ? git : login }

    static func load(from file: URL) -> Self? {
        guard let data = try? Data(contentsOf: file) else { return nil }
        let decoder = JSONDecoder()
        if let record = try? decoder.decode(Self.self, from: data) {
            guard record.git == nil || record.git != record.login else { return nil }
            return record
        }

        // Older releases kept the 9E public key in the device record and a
        // snapshot of that whole record alongside 9A. Import only matching
        // records. The next explicit pairing writes the new format atomically.
        struct LegacyDevice: Decodable, Equatable {
            let serial: UInt
            let certificate: String
            let `public`: String
        }
        struct LegacyLogin: Decodable {
            let device: LegacyDevice
            let key: Data
        }
        guard let old = try? decoder.decode(LegacyDevice.self, from: data) else { return nil }
        var pairing = Self(device: PairedDevice(serial: old.serial, certificate: old.certificate))
        if old.public.hasPrefix("ssh-ed25519 ") {
            pairing.git = Data(base64Encoded: String(old.public.dropFirst("ssh-ed25519 ".count)))
        }
        let loginFile = file.deletingLastPathComponent().appendingPathComponent("paired-login.json")
        if let data = try? Data(contentsOf: loginFile),
           let login = try? decoder.decode(LegacyLogin.self, from: data),
           login.device == old, login.key != pairing.git {
            pairing.login = login.key
        }
        return pairing
    }

    func save(to file: URL) throws {
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(),
                                                withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try JSONEncoder().encode(self).write(to: file, options: .atomic)
    }

    /// A confirmation is for the fingerprint shown to the user, re-read on
    /// the same device after the dialog. Never learn a key just by unlocking.
    mutating func confirm(_ slot: KeySlot, key: Data, fingerprint: String, in file: URL) throws {
        guard fingerprint == LoginSettings.fingerprint(key) else {
            throw ServiceError("\(slot.rawValue) 公钥已更改，请重新核对。")
        }
        guard key != self[slot == .git ? .login : .git] else {
            throw ServiceError("9A 与 9E 必须使用不同的密钥。")
        }
        var updated = self
        if slot == .git { updated.git = key } else { updated.login = key }
        try updated.save(to: file)
        self = updated
    }
}
