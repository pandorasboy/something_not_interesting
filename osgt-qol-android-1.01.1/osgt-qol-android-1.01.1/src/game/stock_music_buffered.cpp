#include "stock_music_buffered.hpp"
#include "stock_music_buffered_core.hpp"
#include "stock_music_clock.hpp"
#include "music_preview_android.hpp"
#include "game/game.hpp"
#include "game/signatures.hpp"
#include "game/struct/components/gamelogic.hpp"
#include "game/struct/world/worldrenderer.hpp"
#include <android/log.h>
#include <chrono>
#include <dlfcn.h>
#include <sys/mman.h>
#include <unistd.h>
#include <set>

namespace stock_music_buffered {
namespace {
using NativeMusic=void(*)(GameLogicComponent*,std::string,float);
using Resolve=std::string(*)(App*,std::string);
using GetAudio=void*(*)();
using Platform=int(*)();
NativeMusic nativeMusic=nullptr;
Resolve resolve=nullptr;
GetAudio getAudio=nullptr;
Platform platform=nullptr;
const unsigned char* image=nullptr;
const void* sheetReturn=nullptr;
void** slot=nullptr;
bool installed=false, checked=false;
struct State {
    WorldRenderer* renderer=nullptr;
    GameLogicComponent* logic=nullptr;
    World* world=nullptr;
    const Tile* tiles=nullptr;
    unsigned revision=0;
    int width=0,height=0;
    double frameAt=0,target=0,lastScan=0;
    std::set<std::string> keys;
    std::vector<std::pair<std::string,std::string>> files;
    size_t next=0;
    bool requested=false,ready=false,failed=false;
} state;
double nowMs(){return std::chrono::duration<double,std::milli>(
    std::chrono::steady_clock::now().time_since_epoch()).count();}
using stock_music_clock::read;
bool verify() {
    if(checked)return image!=nullptr;
    checked=true;
    auto* h=game::GameHarness::get().getGameHandle();if(!h)return false;
    auto* p=dlsym(h,"_ZN18GameLogicComponent16PlaySoundAsMusicESsf");
    Dl_info info{};
    if(!p||!dladdr(p,&info)||!info.dli_fbase)return false;
    const auto* base=static_cast<const unsigned char*>(info.dli_fbase);
    auto* a=dlsym(h,"_ZN13WorldRenderer11AdvanceSongEv");
    auto* r=dlsym(h,"_ZN3App16GetSmartFileNameESs");
    auto* g=dlsym(h,"_Z15GetAudioManagerv");
    auto* em=dlsym(h,"_Z21GetEmulatedPlatformIDv");
    // Full 4.03-specific call-site, PLT and relocation target verification.
    // This is a data-pointer change, not a function-prologue detour.
    if(p!=base+0xbdeab8||a!=base+0xd699e4||r!=base+0xb33238||g!=base+0xb2cf48||
       !em||read<uint32_t>(p,0)!=0xd10203ffu||
       read<uint32_t>(a,0)!=0xd10303ffu||
       read<uint32_t>(base,0xd6a87c)!=0x97ef23a5u||
       read<uint32_t>(base,0x933710)!=0xf000a450u||
       read<uint32_t>(base,0x933714)!=0xf947ae11u||
       read<uint32_t>(base,0x933718)!=0x913d6210u||
       read<uint32_t>(base,0x93371c)!=0xd61f0220u)return false;
    auto** got=reinterpret_cast<void**>(const_cast<unsigned char*>(base)+0x1dbef58);
    if(__atomic_load_n(got,__ATOMIC_ACQUIRE)!=p)return false;
    nativeMusic=reinterpret_cast<NativeMusic>(p);
    resolve=reinterpret_cast<Resolve>(r);getAudio=reinterpret_cast<GetAudio>(g);
    platform=reinterpret_cast<Platform>(em);
    sheetReturn=base+0xd6a880;slot=got;image=base;return true;
}
void play(GameLogicComponent* logic,std::string name,float gain) {
    // Only the exact native AdvanceSong call site may enter the mixer.
    // Preview music, other music events and all ordinary SFX remain native.
    const void* caller=__builtin_return_address(0);
    if(caller==sheetReturn&&state.ready&&logic==state.logic&&logic&&
       logic->m_pWorld==state.world&&state.keys.count(name)) {
        const int delay=delayMs(state.target,nowMs());
        if(delay>=0) {
            auto* app=real::GetApp();
            auto* audio=getAudio();
            auto* volume=app?app->GetVar("music_vol"):nullptr;
            if(audio&&volume&&volume->GetType()==Variant::TYPE_FLOAT) {
                // Preserve the native volume calculation and SFX mute flag.
                float actual=std::min(1.f,volume->GetFloat()*gain);
                if(platform()==0) {
                    actual*=.5f;
                    if(name.find("bass_")!=std::string::npos)actual*=.7f;
                }
                if(actual<=0.f||!read<uint8_t>(audio,0x3c))return;
                if(std::isfinite(actual)&&music_android::queueStockNote(name,actual,delay))return;
            }
        }
    }
    nativeMusic(logic,std::move(name),gain);
}
bool install() {
    if(installed)return true;
    if(!verify()||!slot||__atomic_load_n(slot,__ATOMIC_ACQUIRE)!=reinterpret_cast<void*>(nativeMusic))return false;
    const long size=sysconf(_SC_PAGESIZE);
    if(size<=0||(size&(size-1))!=0)return false;
    const uintptr_t page=reinterpret_cast<uintptr_t>(slot)&~(static_cast<uintptr_t>(size)-1);
    // This slot is inside GNU_RELRO in the supplied ELF. Make only its
    // data page writable briefly; never make an executable page writable.
    if(mprotect(reinterpret_cast<void*>(page),size,PROT_READ|PROT_WRITE)!=0)return false;
    __atomic_store_n(slot,reinterpret_cast<void*>(&play),__ATOMIC_RELEASE);
    if(mprotect(reinterpret_cast<void*>(page),size,PROT_READ)!=0) {
        __atomic_store_n(slot,reinterpret_cast<void*>(nativeMusic),__ATOMIC_RELEASE);
        mprotect(reinterpret_cast<void*>(page),size,PROT_READ);return false;
    }
    installed=true;
    __android_log_print(ANDROID_LOG_INFO,"OSGTMusic","Buffered stock sheet dispatch active");
    return true;
}
void resetSession() {
    state.ready=false;
    if(state.requested)music_android::stopStockMixer();
    state.requested=false;state.failed=false;state.files.clear();state.next=0;
}
std::set<std::string> collect(const WorldTileMap& map) {
    std::set<std::string> result;
    if(map.m_sizeX<=0||map.m_sizeY<=0||map.m_tiles.size()>100000)return result;
    for(size_t i=0;i<map.m_tiles.size();++i) {
        const int type=music_preview::typeForItem(static_cast<uint16_t>(map.m_tiles[i].m_itemBGID));
        if(!music_preview::audible(type))continue;
        const int row=static_cast<int>(i/static_cast<size_t>(map.m_sizeX))%14;
        auto path=music_preview::samplePath({type,row,100});
        if(!path.empty())result.insert(std::move(path));
    }
    return result;
}
}
void reset() {
    resetSession();state=State{};
}
void frame(WorldRenderer* renderer,double now,int delta) {
    if(!renderer||!renderer->m_pWorld)return reset();
    if(!verify())return;
    auto* app=real::GetApp();auto* logic=app?app->GetGameLogic():nullptr;
    if(!logic||logic->m_pWorldRenderer!=renderer||logic->m_pWorld!=renderer->m_pWorld)return reset();
    auto* world=renderer->m_pWorld;const auto& map=world->m_tiles;
    if(state.world!=world||state.renderer!=renderer||state.tiles!=map.m_tiles.data()||
       state.width!=map.m_sizeX||state.height!=map.m_sizeY||now-state.frameAt>500.) {
        reset();state.world=world;state.renderer=renderer;state.logic=logic;
        state.tiles=map.m_tiles.data();state.width=map.m_sizeX;state.height=map.m_sizeY;
        state.lastScan=-1000.;
    }
    state.frameAt=now;
    state.target=deadline(now,read<float>(renderer,0x16c),read<float>(renderer,0x174),delta);
    const auto revision=world->m_TilesDirtyVersion;
    if(state.lastScan<0||(revision!=state.revision&&now-state.lastScan>=300.)) {
        auto keys=collect(map);
        state.revision=revision;state.lastScan=now;
        if(keys!=state.keys) {
            resetSession();state.keys.swap(keys);
            if(state.keys.size()>320) {state.failed=true;return;}
            for(const auto& key:state.keys)state.files.emplace_back(key,std::string());
        }
    }
    if(state.failed||state.files.empty())return;
    // Resolve at most one note path per update. All decoding is performed
    // off the game thread by the embedded Java mixer, not by the sequencer.
    if(state.next<state.files.size()) {
        auto& item=state.files[state.next++];
        item.second=resolve(app,item.first);
        return;
    }
    if(!state.requested) {
        state.requested=music_android::prepareStockMixer(state.files);
        if(!state.requested)state.failed=true;
        return;
    }
    const int ready=music_android::stockMixerState();
    if(ready<0) {
        state.ready=false;state.failed=true;music_android::stopStockMixer();state.requested=false;
        __android_log_print(ANDROID_LOG_WARN,"OSGTMusic","Buffered samples unavailable, retaining original audio");
        return;
    }
    if(ready==1&&!state.ready) {
        state.ready=install();
        if(!state.ready) {state.failed=true;music_android::stopStockMixer();state.requested=false;}
    } else if(ready!=1)state.ready=false;
}
}
