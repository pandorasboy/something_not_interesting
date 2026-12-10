#pragma once
#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>

namespace gt403::TileCoordinateModel {
struct Position {std::int32_t x,y;};
inline Position position(std::int32_t index,std::int32_t width) {
    if(width<=0) throw std::invalid_argument("width must be positive");
    return {index%width,index/width};
}
struct Coordinates {std::uint8_t x,y;};
inline std::uint32_t index(std::optional<Coordinates> tile,std::uint32_t width) {
    if(!tile) return UINT32_MAX;
    return width*tile->y+tile->x;
}
struct Entry {std::int32_t key;std::uint32_t value;};
inline std::uint32_t lookup(std::optional<Coordinates> tile,std::uint32_t width,
                            const std::array<Entry,3>& sorted_entries,bool empty) {
    if(!tile || empty) return UINT32_MAX;
    const auto key=static_cast<std::int32_t>(index(tile,width));
    for(const auto& entry:sorted_entries) {
        if(entry.key==key) return entry.value;
        if(entry.key>key) break;
    }
    return UINT32_MAX;
}
} // namespace gt403::TileCoordinateModel
