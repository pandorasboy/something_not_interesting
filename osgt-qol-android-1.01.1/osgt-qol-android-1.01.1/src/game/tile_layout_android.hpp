#pragma once
#include "tile_layout.hpp"

class World;
class SurfaceAnim;
struct ItemInfo;
struct Tile;

namespace tiles_android {
extern std::vector<std::string> files;
extern std::string activeFile;
extern tile_layout::Layout layout;
extern const World* activeWorld;
extern uint64_t generation;
extern std::string status;
tile_layout::Cell capture(const Tile& tile);
tile_layout::NativeAtlas nativeAtlas(uint16_t id,const ItemInfo& item,SurfaceAnim** atlas=nullptr);
bool displayObjects(const World& world,std::vector<tile_layout::DisplayObject>& objects);
bool openPicker();
bool exportWorld(const World* world);
bool refreshFiles();
bool deletePreset(const std::string& filename);
bool apply(size_t index,const World* world);
void clear();
}
