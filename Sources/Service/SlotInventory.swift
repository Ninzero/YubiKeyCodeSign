import Foundation
import SigningShared

extension KeyBindings {
    // A user can confirm a replacement for one purpose and leave the old
    // binding in the other. A slot number alone cannot identify that grant.
    func purposes(using binding: KeyBinding) -> [KeyPurpose] {
        KeyPurpose.allCases.filter { self[$0] == binding }
    }
}

/// The menu submits a complete selection and the ID of the snapshot it
/// displayed. A missing or broken *unchanged* slot must not block editing
/// the other purpose. A newly selected key needs a matching live read too.
struct SlotInventory {
    let id = UUID()
    let slots: [SlotInfo]

    @MainActor func confirm(_ proposal: KeyBindings, replacing old: KeyBindings, id: UUID?,
                 read: (PIVSlot) async throws -> SlotInfo) async throws {
        guard id == self.id else { throw ServiceError("槽位列表已更新，请重新选择。") }
        var checked = Set<PIVSlot>()
        for purpose in KeyPurpose.allCases where proposal[purpose] != old[purpose] {
            guard let binding = proposal[purpose] else { continue }
            guard slots.contains(where: { $0.slot == binding.slot && $0.binding == binding }) else {
                throw ServiceError("请选择已扫描到的可用密钥。")
            }
            if checked.insert(binding.slot).inserted {
                let fresh = try await read(binding.slot)
                guard fresh.slot == binding.slot, fresh.binding == binding else {
                    throw ServiceError("\(binding.slot.name) 密钥或策略已更改，请重新扫描并核对。")
                }
            }
        }
    }
}
