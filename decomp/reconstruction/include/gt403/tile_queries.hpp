#pragma once

#include <cstdint>

namespace gt403::TileQueryModel {

struct State {
    std::uint32_t effect_end;
    std::uint32_t background_end;
    std::uint32_t damage_end;
    std::uint32_t damage_source;
    std::uint8_t damage;
    std::uint8_t damage_flags;
    std::uint16_t foreground;
    std::uint16_t background;
};

template<class Timing>
bool did_effect_just_end(State& tile, Timing& timing) {
    const auto end = tile.effect_end;
    const auto now = timing.tick(timing.active_system(timing.base_app()));
    if (end >= now || tile.effect_end == 0) return false;
    tile.effect_end = 0;
    return true;
}

template<class Timing>
bool did_background_effect_just_end(State& tile, Timing& timing) {
    const auto end = tile.background_end;
    const auto now = timing.tick(timing.active_system(timing.base_app()));
    if (end > now || tile.background_end == 0) return false;
    tile.background_end = 0;
    return true;
}

template<class Timing, class Items>
float health_percent(State& tile, Timing& timing, Items& items) {
    if (tile.damage == 0) return 1.0f;
    const auto end = tile.damage_end;
    const auto now = timing.tick(timing.active_system(timing.base_app()));
    if (end < now) {
        tile.damage = 0;
        tile.damage_end = 0;
        tile.damage_flags = 0;
        tile.damage_source = UINT32_MAX;
        return 1.0f;
    }
    const auto manager = items.manager();
    const auto item = tile.foreground == 0 ? tile.background : tile.foreground;
    const float ratio = static_cast<float>(tile.damage) /
                        static_cast<float>(items.hit_capacity(manager, item));
    return 1.0f - ratio;
}

template<class Collision>
bool is_collidable_horiz(std::uint32_t collision_type, std::uint8_t flags,
                         float direction, std::uint32_t player, std::uintptr_t world,
                         bool option, Collision&& collidable) {
    if (collision_type != 5) return collidable(player, world, option);
    const bool flipped = (flags & 0x20) != 0;
    if (direction > 0 && flipped) return false;
    return direction >= 0 || flipped;
}

}  // namespace gt403::TileQueryModel
