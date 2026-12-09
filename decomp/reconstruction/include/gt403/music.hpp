#pragma once
#include <array>
#include <cstdint>

namespace gt403 {
// These interfaces represent observed reads/calls, not native object layouts.
struct MusicTile {
    std::uint16_t foreground;
    std::uint16_t background;
    bool has_extra;
    std::int32_t extra_value_34;
};
struct MusicMap {
    virtual ~MusicMap() = default;
    virtual int width() = 0;
    virtual int height() = 0;
    virtual MusicTile tile_at(int x, int y) = 0;
    virtual int item_type(std::uint16_t item) = 0;
};
struct LockTempo {
    virtual ~LockTempo() = default;
    virtual bool has_lock_with_extra() = 0;
    virtual int negative_id_index() = 0;
    virtual int access_id(int index) = 0;
};
struct SongState {
    int current_column;    // native 0x15c
    int previous_column;   // 0x160
    int first_column;      // 0x164
    int last_column;       // 0x168
    float interval;        // 0x174
    std::array<std::uint8_t, 0x70> region_3eec;
};
bool musical_background(std::uint16_t id) noexcept;
int FindMusic(MusicMap& map, bool last);
void CalculateSongEnds(SongState& state, MusicMap& map, LockTempo& lock);
} // namespace gt403
