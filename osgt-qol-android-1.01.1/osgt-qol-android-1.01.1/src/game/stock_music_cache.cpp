#include "stock_music_cache.hpp"
#include "game/game.hpp"
#include "game/struct/world/world.hpp"
#include "game/struct/world/worldrenderer.hpp"
#include <chrono>
#include <dlfcn.h>

namespace stock_music {
namespace {
using FindMusic=int(*)(WorldRenderer*,bool);
FindMusic original=nullptr;
ScanCache cache;
int findMusic(WorldRenderer* renderer,bool last) {
    if(!renderer||!renderer->m_pWorld)return original(renderer,last);
    const auto& world=*renderer->m_pWorld;
    const auto& map=world.m_tiles;
    const Key key{renderer,&world,map.m_tiles.data(),map.m_sizeX,map.m_sizeY,world.m_TilesDirtyVersion};
    const double now=std::chrono::duration<double,std::milli>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    return cache.find(key,last,world.m_IsTilesDirty,now,[&]{return original(renderer,last);});
}
}
void invalidate(){cache.clear();}
void initialize() {
    auto& game=game::GameHarness::get();
    void* target=dlsym(game.getGameHandle(),"_ZN13WorldRenderer9FindMusicEb");
    if(!target)target=dlsym(game.getGameHandle(),"_ZNK13WorldRenderer9FindMusicEb");
    if(!target) {LOG_DEBUG("Stock music scan optimization: native FindMusic symbol unavailable");return;}
    game.hookFunction(target,&findMusic,&original);
    LOG_DEBUG("Stock music scan optimization installed");
}
}
