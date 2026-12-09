#include "gt403/music.hpp"

namespace gt403 {
bool musical_background(std::uint16_t id) noexcept {
    return (id >= 412 && id <= 426) || id == 4192 || id == 5370 ||
           (id >= 4634 && id <= 4638) || id == 4640 || id == 4642 ||
           (id >= 5726 && id <= 5730) || (id >= 6030 && id <= 6034) ||
           (id >= 6808 && id <= 6812) || (id >= 7218 && id <= 7222) ||
           (id >= 10528 && id <= 10532) || (id >= 10828 && id <= 10832);
}

int FindMusic(MusicMap& map, bool last) {
    const int width = map.width();
    const int height = map.height();
    int result = -1;
    // Domain: ordinary map dimensions, no signed integer overflow.
    for (int y = 0; y < height; y += 14)
        for (int x = 0; x < width; ++x)
            for (int row = y; row < height && row < y + 14; ++row) {
                const auto t = map.tile_at(x, row);
                bool found = musical_background(t.background);
                if (!found)
                    found = map.item_type(t.foreground) == 99 &&
                            t.has_extra && t.extra_value_34 >= 1;
                if (found) {
                    result = y * width + x;
                    if (!last) return result;
                }
            }
    return result;
}

void CalculateSongEnds(SongState& s, MusicMap& map, LockTempo& lock) {
    s.first_column = FindMusic(map, false);
    if (s.first_column != -1) {
        s.last_column = FindMusic(map, true);
        if (s.current_column == -1)
            s.previous_column = s.current_column = s.first_column;
    } else {
        s.current_column = s.previous_column = -1;
        s.region_3eec.fill(0);
        // Original does not clear last_column on this path.
    }
    if (lock.has_lock_with_extra()) {
        const int index = lock.negative_id_index();
        if (index == -1) s.interval = 0.15f;
        else s.interval = -60.f / (static_cast<float>(lock.access_id(index)) * 4.f);
    }
}
} // namespace gt403
