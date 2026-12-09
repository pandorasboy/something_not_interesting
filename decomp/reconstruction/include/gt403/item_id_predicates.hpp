#pragma once
#include <cstdint>

namespace gt403::items {
// The original methods consume the low 32 bits of x0 and return a Boolean
// word. The unsigned representation preserves every int bit pattern and
// the observed modular subtraction; no native ItemInfo layout is asserted.
struct ItemIdPredicates {
    static constexpr bool IsCrab(std::uint32_t id) noexcept {
        const auto delta=id-3450U;
        return delta<=10U && (delta&1U)==0;
    }
    static constexpr bool IsStorageBoxExtreme(std::uint32_t id) noexcept {
        return id==6286U || id==6288U || id==6290U || id==10584U;
    }
    static constexpr bool IsPowerGauntlet(std::uint32_t id) noexcept {return id-6868U<11U;}
    static constexpr bool IsShoulderGauntlet(std::uint32_t id) noexcept {return id-6874U<5U;}
    static constexpr bool IsGauntlet(std::uint32_t id) noexcept {return id-6866U<13U;}
    static constexpr bool IsKnightShield(std::uint32_t id) noexcept {return id-7676U<7U;}
    static constexpr bool IsElepant(std::uint32_t id) noexcept {return id-7836U<7U;}
    static constexpr bool IsMaladyEffectItems(std::uint32_t id) noexcept {
        return id==8502U || id-8538U<11U;
    }
    static constexpr bool IsHellFireHorns(std::uint32_t id) noexcept {return id-8006U<7U;}
    static constexpr bool IsBCapes(std::uint32_t id) noexcept {return id-8576U<7U;}
    static constexpr bool IsScim(std::uint32_t id) noexcept {return id-9116U<7U;}
    static constexpr bool IsSacrificialWell(std::uint32_t id) noexcept {return id==9020U;}
    static constexpr bool IsDashRegionItem(std::uint32_t id) noexcept {return id==9270U || id==6142U;}
};
}
