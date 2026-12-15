#pragma once

#include <cmath>

namespace browser_ui {

struct BuildTile { int x, y; };

class BuildTileGate {
public:
    bool enter(BuildTile tile) {
        if (last_.x==tile.x && last_.y==tile.y) return false;
        last_=tile;
        return true;
    }
    void reset() { last_={-1,-1}; }

private:
    BuildTile last_{-1,-1};
};

inline bool buildTarget(float left,float top,float width,float height,
                        int offset,int mapWidth,int mapHeight,BuildTile& tile) {
    constexpr float tileSize=32.f;
    const float footX=left+width*.5f;
    // The bottom edge touches the supporting block. Stay inside the tile above it.
    const float footY=std::nextafter(top+height,top);
    const float x=std::floor(footX/tileSize)+offset;
    const float y=std::floor(footY/tileSize);
    if (!(x>=0 && x<mapWidth && y>=0 && y<mapHeight)) return false;
    tile={static_cast<int>(x),static_cast<int>(y)};
    return true;
}

inline float buildTileCenter(int coordinate) { return coordinate*32.f+16.f; }

} // namespace browser_ui
