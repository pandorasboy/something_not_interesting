#include "stock_music_403.hpp"
#include "game/game.hpp"
#include "game/signatures.hpp"
#include "game/struct/world/world.hpp"
#include "game/struct/world/worldrenderer.hpp"
#include <android/log.h>
#include <chrono>
#include <cstring>
#include <dlfcn.h>
#include <cstdint>

namespace stock_music_403 {
namespace {
constexpr const char* kClock="qol_stock_music_clock";
constexpr const char* kPaths="qol_stock_music_paths";
using Update=void(*)(WorldRenderer*,const CL_Vec2f*,const CL_Vec2f*);
using Advance=void(*)(WorldRenderer*);
using Resolve=std::string(*)(App*,std::string);
using Play=unsigned long(*)(void*,std::string,bool,bool,bool,bool);
using Base=void*(*)();
using Delta=int(*)(void*);
Update originalUpdate=nullptr;
Advance originalAdvance=nullptr;
Resolve originalResolve=nullptr;
Play originalPlay=nullptr;
Base getBase=nullptr;
Delta getDelta=nullptr;
bool clockEnabled=false,pathsEnabled=false;
double lastPoll=-1000.;
thread_local bool inSheet=false;
thread_local PathCache cache;
struct State {
    WorldRenderer* renderer=nullptr;
    World* world=nullptr;
    Tile* tiles=nullptr;
    double lastFrame=0,lastStep=0,report=0;
    float interval=0;
    unsigned steps=0,notes=0,zero=0,resolves=0,hits=0;
    double maxStepMs=0,maxPlayMs=0,maxJitter=0;
} state;
double nowMs() {
    return std::chrono::duration<double,std::milli>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
template<class T> T read(const void* p,size_t offset) {
    T value;std::memcpy(&value,static_cast<const char*>(p)+offset,sizeof(value));return value;
}
template<class T> void write(void* p,size_t offset,T value) {
    std::memcpy(static_cast<char*>(p)+offset,&value,sizeof(value));
}
bool instruction(void* p,size_t offset,uint32_t expected) {
    return p&&read<uint32_t>(p,offset)==expected;
}
void logReport(double now) {
    if(state.report==0)state.report=now;
    if(now-state.report<10000.)return;
    if(state.steps) __android_log_print(ANDROID_LOG_INFO,"OSGTMusic",
        "stock steps=%u notes=%u zeroPlay=%u pathCalls=%u cacheHits=%u maxAdvance=%.2fms maxPlay=%.2fms maxIntervalError=%.2fms clock=%d paths=%d",
        state.steps,state.notes,state.zero,state.resolves,state.hits,state.maxStepMs,state.maxPlayMs,state.maxJitter,clockEnabled,pathsEnabled);
    state.report=now;state.steps=state.notes=state.zero=state.resolves=state.hits=0;
    state.maxStepMs=state.maxPlayMs=state.maxJitter=0;
}
bool enabled(const char* key) {
    auto* app=real::GetApp();
    if(!app)return false;
    auto* v=app->GetVar(key);
    return v->GetType()==Variant::TYPE_UINT32&&v->GetUINT32()==1;
}
void poll(double now) {
    if(now-lastPoll<1000.)return;
    lastPoll=now;clockEnabled=enabled(kClock);pathsEnabled=enabled(kPaths);
}
void toggleClock(VariantList* v) {
    auto* e=v->Get(1).GetEntity();
    clockEnabled=e->GetVar("checked")->GetUINT32()==1;
    real::GetApp()->GetVar(kClock)->Set(static_cast<uint32_t>(clockEnabled));
    state.lastFrame=0;
}
void togglePaths(VariantList* v) {
    auto* e=v->Get(1).GetEntity();
    pathsEnabled=e->GetVar("checked")->GetUINT32()==1;
    real::GetApp()->GetVar(kPaths)->Set(static_cast<uint32_t>(pathsEnabled));
    cache.clear();
}
std::string resolve(App* app,std::string name) {
    if(!inSheet||!isSheetNote(name))return originalResolve(app,std::move(name));
    ++state.resolves;
    if(!pathsEnabled)return originalResolve(app,std::move(name));
    const double now=nowMs();
    bool miss=false;
    auto result=cache.get(name,now,[&]{miss=true;return originalResolve(app,name);});
    if(!miss)++state.hits;
    return result;
}
unsigned long play(void* audio,std::string name,bool a,bool b,bool c,bool d) {
    if(!inSheet)return originalPlay(audio,std::move(name),a,b,c,d);
    const double start=nowMs();
    auto result=originalPlay(audio,std::move(name),a,b,c,d);
    ++state.notes;if(!result)++state.zero;
    state.maxPlayMs=std::max(state.maxPlayMs,nowMs()-start);
    return result;
}
void advance(WorldRenderer* renderer) {
    // Measure actual native column work; never change native note handling,
    // locks, rack semantics, volume, or the live world map.
    if(!renderer||read<int>(renderer,0x15c)<0||read<int>(renderer,0x164)<0||read<int>(renderer,0x168)<0) {
        originalAdvance(renderer);return;
    }
    const double start=nowMs();
    const float interval=read<float>(renderer,0x174);
    if(state.lastStep>0&&interval==state.interval&&start-state.lastStep<500.)
        state.maxJitter=std::max(state.maxJitter,std::abs(start-state.lastStep-interval*1000.));
    state.lastStep=start;state.interval=interval;
    const bool old=inSheet;inSheet=true;
    originalAdvance(renderer);
    inSheet=old;++state.steps;
    state.maxStepMs=std::max(state.maxStepMs,nowMs()-start);
}
void update(WorldRenderer* renderer,const CL_Vec2f* a,const CL_Vec2f* b) {
    const double now=nowMs();
    poll(now);
    auto* world=renderer?renderer->m_pWorld:nullptr;
    auto* tiles=world?world->m_tiles.m_tiles.data():nullptr;
    if(state.renderer!=renderer||state.world!=world||state.tiles!=tiles) {
        state=State{};state.renderer=renderer;state.world=world;state.tiles=tiles;
        cache.clear();
    }
    const double elapsed=state.lastFrame>0?now-state.lastFrame:0.;
    state.lastFrame=now;
    // Matches the lock-extra test at OnUpdate+0x20c. Do not advance music
    // while the stock client has disabled it or while transitioning worlds.
    auto* lock=world?world->m_pWorldLockTile:nullptr;
    const bool active=lock&&lock->m_pTileExtra&&
        !(read<uint8_t>(lock->m_pTileExtra,9)&0x10)&&
        read<int>(renderer,0x15c)>=0&&read<int>(renderer,0x164)>=0&&read<int>(renderer,0x168)>=0;
    if(active&&clockEnabled&&getBase&&getDelta) {
        auto* base=getBase();
        if(base) {
            const auto interval=read<float>(renderer,0x174);
            const auto acc=read<float>(renderer,0x16c);
            write(renderer,0x16c,correctedAccumulator(acc,interval,getDelta(base),elapsed));
        }
    }
    originalUpdate(renderer,a,b);
    if(active)logReport(now);
    else state.lastStep=0;
}
}
void initialize() {
    auto& game=game::GameHarness::get();
    auto* h=game.getGameHandle();if(!h)return;
    void* u=dlsym(h,"_ZN13WorldRenderer8OnUpdateE7CL_Vec2IfES1_");
    void* a=dlsym(h,"_ZN13WorldRenderer11AdvanceSongEv");
    void* r=dlsym(h,"_ZN3App16GetSmartFileNameESs");
    void* p=dlsym(h,"_ZN19AudioManagerAndroid4PlayESsbbbb");
    getBase=reinterpret_cast<Base>(dlsym(h,"_Z10GetBaseAppv"));
    getDelta=reinterpret_cast<Delta>(dlsym(h,"_ZN7BaseApp12GetDeltaTickEv"));
    // Validate the uploaded ARM64 implementation before interpreting its
    // private offsets, and never install on another revision.
    if(!instruction(u,0,0xd10243ff)||!instruction(u,0x228,0xbd41e801)||
       !instruction(u,0x22c,0xbd417660)||!instruction(u,0x230,0xbd416e63)||
       !instruction(u,0x288,0xbd016e61)||!instruction(a,0,0xd10303ff)||
       !instruction(a,0x44,0xb9416668)||!instruction(p,0,0xd10343ff)||!r||
       !instruction(reinterpret_cast<void*>(getDelta),0,0xb941e800)||!getBase) {
        __android_log_print(ANDROID_LOG_WARN,"OSGTMusic","4.03 engine signature mismatch; stock optimization disabled");
        return;
    }
    game.hookFunction(r,&resolve,&originalResolve);
    game.hookFunction(p,&play,&originalPlay);
    game.hookFunction(a,&advance,&originalAdvance);
    game.hookFunction(u,&update,&originalUpdate);
    auto& options=game::OptionsManager::get();
    options.addCheckboxOption("qol","Performance",kClock,"Experimental: precise music clock",&toggleClock);
    options.addCheckboxOption("qol","Performance",kPaths,"Experimental: cache music note paths",&togglePaths);
    __android_log_print(ANDROID_LOG_INFO,"OSGTMusic","Verified 4.03 stock music diagnostics and opt-in optimizations installed");
}
}
