#pragma once

#include <array>
#include <cstdint>

namespace gt403::ClothingQueryModel {

struct Items {
    std::uint16_t hair;
    std::uint16_t chest;
    std::uint16_t shoes;
};

inline std::array<std::int32_t, 2> growformer_offset(const Items& worn, const Items* transmutated,
                                                    std::uint8_t facing_flags) {
    const auto& selected = transmutated ? *transmutated : worn;
    const bool matching_shoes = selected.shoes == 7384;
    const bool matching_chest = selected.chest == 3464;
    const bool matching_hair = selected.hair == 10048;
    const bool zero = !matching_shoes || (facing_flags & 1) || matching_chest || matching_hair;
    return {0, zero ? 0 : -6};
}

inline bool allow_neon_wings(const Items& worn, const Items* transmutated) {
    return (transmutated ? *transmutated : worn).hair != 10048;
}

}  // namespace gt403::ClothingQueryModel
