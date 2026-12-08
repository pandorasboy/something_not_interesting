#include "stock_music_preload.hpp"
#include "stock_music_preload_core.hpp"
#include "stock_music_clock.hpp"
#include "music_preview.hpp"
#include "game/game.hpp"
#include "game/signatures.hpp"
#include "game/struct/components/gamelogic.hpp"
#include "game/struct/world/worldrenderer.hpp"
#include <android/log.h>
#include <dlfcn.h>
#include <set>

namespace stock_music_preload {
namespace {
using Resolve=std::string(*)(App*,std::string);
using GetAudio=void*(*)();
using Preload=void(*)(void*,std::string,bool,bool,bool,bool);
Resolve resolve=nullptr;
GetAudio getAudio=nullptr;
Preload preload=nullptr;
bool checked=false;
const void* worldKey=nullptr;
const void* tileKey=nullptr;
const void* audioKey=nullptr;
unsigned revision=0;
double lastLoad=-1000;
std::set<std::string> attempted;
using stock_music_clock::read;
bool verify() {
    if(checked)return preload&&resolve&&getAudio;
    checked=true;
    auto* h=game::GameHarness::get().getGameHandle();if(!h)return false;
    auto* p=dlsym(h,"_ZN19AudioManagerAndroid7PreloadESsbbbb");
    auto* r=dlsym(h,"_ZN3App16GetSmartFileNameESs");
    auto* g=dlsym(h,"_Z15GetAudioManagerv");
    Dl_info info{};
    if(!p||!dladdr(p,&info)||!info.dli_fbase)return false;
    auto* base=static_cast<const unsigned char*>(info.dli_fbase);
    // Native Play uses vtable slot 0x38 for this exact Preload routine
    // with the same four false flags used by sheet notes. Verify both.
    if(p!=base+0x9ee918||r!=base+0xb33238||g!=base+0xb2cf48||
       read<uint32_t>(p,0)!=0xd102c3ffu||
       read<uint32_t>(base,0x9efac8)!=0xf9401d14u||
       read<uint32_t>(base,0x9efaec)!=0xd63f0280u)return false;
    preload=reinterpret_cast<Preload>(p);
    resolve=reinterpret_cast<Resolve>(r);
    getAudio=reinterpret_cast<GetAudio>(g);
    return true;
}
}
void reset() {
    worldKey=tileKey=audioKey=nullptr;revision=0;attempted.clear();lastLoad=-1000;
}
void frame(WorldRenderer* renderer,double now,int delta) {
    if(!renderer||!renderer->m_pWorld||!verify())return;
    auto* app=real::GetApp();
    auto* logic=app?app->GetGameLogic():nullptr;
    auto* world=renderer->m_pWorld;
    if(!logic||logic->m_pWorld!=world||logic->m_pWorldRenderer!=renderer)return;
    const auto& map=world->m_tiles;
    auto* audio=getAudio();
    if(!audio||!read<void*>(audio,0)||read<void*>(read<void*>(audio,0),0x38)!=reinterpret_cast<void*>(preload))return;
    if(worldKey!=world||tileKey!=map.m_tiles.data()||audioKey!=audio) {
        reset();worldKey=world;tileKey=map.m_tiles.data();audioKey=audio;
    }
    if(revision!=world->m_TilesDirtyVersion) {
        revision=world->m_TilesDirtyVersion;
        // Existing sample names remain valid; new sheet IDs are discovered
        // directly from the next columns. No pointers into tiles are cached.
    }
    if(now-lastLoad<50.||attempted.size()>=320||
       !quietFrame(read<float>(renderer,0x16c),read<float>(renderer,0x174),delta))return;
    const int width=map.m_sizeX,height=map.m_sizeY;
    const int first=read<int>(renderer,0x164),last=read<int>(renderer,0x168);
    int col=read<int>(renderer,0x15c);
    if(width<=0||width>1024||height<=0||height>1024||
       first<0||last<first||last>=width*height||col<first||col>last)return;
    // Look ahead up to eight staff columns. No world-wide scans. At most
    // one new native sample per quiet update; the original cache owns it.
    for(int ahead=0;ahead<8;++ahead) {
        const int x=col%width,top=col/width;
        for(int y=top;y<top+14&&y<height;++y) {
            const size_t i=static_cast<size_t>(y)*width+x;
            if(i>=map.m_tiles.size())continue;
            const int type=music_preview::typeForItem(static_cast<uint16_t>(map.m_tiles[i].m_itemBGID));
            if(!music_preview::audible(type))continue;
            const auto key=music_preview::samplePath({type,y%14,100});
            if(key.empty()||!attempted.insert(key).second)continue;
            lastLoad=now;
            // Same filename resolver and original cache used by native
            // PlaySoundAsMusic. Never substitute a file or play a note here.
            const auto path=resolve(app,key);
            if(!path.empty())preload(audio,path,false,false,false,false);
            return;
        }
        const int next=nextColumn(col,first,last,width,height);
        if(next<0||next==col)break;
        col=next;
    }
}
}
