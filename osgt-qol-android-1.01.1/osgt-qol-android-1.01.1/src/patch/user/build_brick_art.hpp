#pragma once

#include <cstdint>

namespace browser_ui {

struct BrickBounds { int left, top, right, bottom; };

// Two unequal bricks in each row, with the mortar joint alternating sides.
constexpr int kBuildArtEdge=128;
constexpr uint32_t kBuildArtFill=0xa7d7e9ffu;
constexpr uint32_t kBuildArtInk=0x225871ffu;
constexpr BrickBounds kBuildBricks[] = {
    {29,28,52,43}, {55,28,96,43},
    {33,45,72,60}, {75,45,102,60},
    {29,62,52,77}, {55,62,96,77},
    {33,79,72,94}, {75,79,102,94},
};

} // namespace browser_ui
