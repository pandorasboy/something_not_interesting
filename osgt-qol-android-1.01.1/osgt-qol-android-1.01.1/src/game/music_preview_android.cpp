#include "music_preview_android.hpp"
#include "music_library.hpp"
#include "music_export.hpp"
#include "stock_note_paths.hpp"
#include "tile_layout_android.hpp"
#include <array>
#include <android/log.h>
#include <cmath>
#include "game/game.hpp"
#include "game/signatures.hpp"
#include "game/struct/components/gamelogic.hpp"
#include <chrono>
#include <dirent.h>
#include <fstream>
#include <set>
#include <sys/stat.h>
#include <mutex>
#include <map>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include "music_preview_dex.hpp"

namespace music_android {
music_preview::Preview preview;
std::vector<std::string> songs;
size_t selected=0;
std::string status;
bool preparing=false;
namespace {
constexpr const char* kHelper="com.osgtqol.music.MusicImportActivity";
jstring JNICALL validateSong(JNIEnv*,jclass,jbyteArray);
jstring JNICALL validateTiles(JNIEnv*,jclass,jbyteArray);
std::mutex helperMutex;
jclass helperClass=nullptr;
struct Jni {
    JavaVM* vm=game::GameHarness::get().getJavaVM();
    JNIEnv* e=nullptr;
    bool attached=false, frame=false;
    Jni() {
        if(!vm) return;
        if(vm->GetEnv(reinterpret_cast<void**>(&e),JNI_VERSION_1_6)==JNI_EDETACHED) {
            if(vm->AttachCurrentThread(&e,nullptr)!=JNI_OK) e=nullptr;
            else attached=true;
        }
        if(e) { frame=e->PushLocalFrame(64)==JNI_OK; if(!frame && e->ExceptionCheck()) e->ExceptionClear(); }
    }
    ~Jni() { if(e && frame) e->PopLocalFrame(nullptr); if(attached) vm->DetachCurrentThread(); }
    bool ok() { if(!e || !frame) return false; if(e->ExceptionCheck()) { e->ExceptionClear(); return false; } return true; }
    jobject app() {
        if(!ok()) return nullptr;
        jclass c=e->FindClass("android/app/ActivityThread");
        if(!ok()||!c) return nullptr;
        jmethodID m=e->GetStaticMethodID(c,"currentApplication","()Landroid/app/Application;");
        if(!ok()||!m) return nullptr;
        jobject a=e->CallStaticObjectMethod(c,m);
        return ok()?a:nullptr;
    }
    jclass helper(jobject a) {
        if(!a||!ok()) return nullptr;
        std::lock_guard<std::mutex> lock(helperMutex);
        if(helperClass)return helperClass;
        jclass ac=e->GetObjectClass(a);
        jmethodID get=e->GetMethodID(ac,"getClassLoader","()Ljava/lang/ClassLoader;");
        if(!ok()||!get)return nullptr;
        jobject parent=e->CallObjectMethod(a,get);
        if(!ok()||!parent)return nullptr;
        jobject loader=nullptr;
        jclass dex=e->FindClass("dalvik/system/InMemoryDexClassLoader");
        if(ok()&&dex) {
            jmethodID ctor=e->GetMethodID(dex,"<init>","(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V");
            if(ok()&&ctor) {
                jobject buf=e->NewDirectByteBuffer(const_cast<unsigned char*>(kMusicPreviewDex),sizeof(kMusicPreviewDex));
                if(ok()&&buf) {loader=e->NewObject(dex,ctor,buf,parent);if(!ok())loader=nullptr;}
            }
        }
        if(!loader) {
            // Android 21-25 fallback: private, read-only code-cache DEX.
            jmethodID cache=e->GetMethodID(ac,"getCodeCacheDir","()Ljava/io/File;");
            if(!ok()||!cache)return nullptr;
            jobject dir=e->CallObjectMethod(a,cache);
            if(!ok()||!dir)return nullptr;
            jclass fc=e->GetObjectClass(dir);
            jmethodID abs=e->GetMethodID(fc,"getAbsolutePath","()Ljava/lang/String;");
            if(!ok()||!abs)return nullptr;
            auto js=static_cast<jstring>(e->CallObjectMethod(dir,abs));
            if(!ok()||!js)return nullptr;
            const char* raw=e->GetStringUTFChars(js,nullptr);
            if(!raw){ok();return nullptr;}
            std::string cachePath(raw);e->ReleaseStringUTFChars(js,raw);
            std::string path=cachePath+"/qol-music-XXXXXX";
            std::vector<char> name(path.begin(),path.end());name.push_back(0);
            int fd=mkstemp(name.data());if(fd<0)return nullptr;
            bool good=fchmod(fd,S_IRUSR)==0;
            size_t pos=0;
            while(good&&pos<sizeof(kMusicPreviewDex)) {
                auto n=write(fd,kMusicPreviewDex+pos,sizeof(kMusicPreviewDex)-pos);
                if(n<=0)good=false;else pos+=static_cast<size_t>(n);
            }
            if(close(fd)!=0)good=false;
            std::string dexPath=std::string(name.data())+".dex";
            if(good&&rename(name.data(),dexPath.c_str())!=0)good=false;
            if(!good){unlink(name.data());return nullptr;}
            dex=e->FindClass("dalvik/system/DexClassLoader");
            if(!ok()||!dex){unlink(dexPath.c_str());return nullptr;}
            jmethodID ctor=e->GetMethodID(dex,"<init>","(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V");
            if(!ok()||!ctor){unlink(dexPath.c_str());return nullptr;}
            jstring file=e->NewStringUTF(dexPath.c_str()),cacheDir=e->NewStringUTF(cachePath.c_str());
            if(!ok()||!file||!cacheDir){unlink(dexPath.c_str());return nullptr;}
            loader=e->NewObject(dex,ctor,file,cacheDir,nullptr,parent);
            if(!ok()||!loader){unlink(dexPath.c_str());return nullptr;}
        }
        jclass lc=e->GetObjectClass(loader);
        jmethodID load=e->GetMethodID(lc,"loadClass","(Ljava/lang/String;)Ljava/lang/Class;");
        if(!ok()||!load)return nullptr;
        auto c=static_cast<jclass>(e->CallObjectMethod(loader,load,e->NewStringUTF(kHelper)));
        if(!ok()||!c)return nullptr;
        const JNINativeMethod imports[]={
            {"validateSong","([B)Ljava/lang/String;",reinterpret_cast<void*>(&validateSong)},
            {"validateTiles","([B)Ljava/lang/String;",reinterpret_cast<void*>(&validateTiles)}
        };
        const auto registered=e->RegisterNatives(c,imports,2);
        if(!ok()||registered!=JNI_OK)return nullptr;
        jmethodID install=e->GetStaticMethodID(c,"install","(Landroid/content/Context;)V");
        if(!ok()||!install)return nullptr;
        e->CallStaticVoidMethod(c,install,a);
        if(!ok())return nullptr;
        helperClass=static_cast<jclass>(e->NewGlobalRef(c));
        return ok()?helperClass:nullptr;
    }
};
std::string folder(const char* name="music-preview") {
    Jni j; jobject a=j.app(); if(!a) return {};
    jclass c=j.e->GetObjectClass(a);
    jmethodID m=j.e->GetMethodID(c,"getFilesDir","()Ljava/io/File;");
    if(!j.ok()||!m) return {};
    jobject f=j.e->CallObjectMethod(a,m); if(!j.ok()||!f) return {};
    c=j.e->GetObjectClass(f);
    m=j.e->GetMethodID(c,"getAbsolutePath","()Ljava/lang/String;");
    if(!j.ok()||!m) return {};
    auto path=static_cast<jstring>(j.e->CallObjectMethod(f,m));
    if(!j.ok()||!path) return {};
    const char* p=j.e->GetStringUTFChars(path,nullptr); if(!p) {j.ok();return {};}
    std::string result(p); j.e->ReleaseStringUTFChars(path,p);
    return result+"/"+name;
}
double nowMs() {
    return std::chrono::duration<double,std::milli>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
struct Timing {
    unsigned count=0;
    double total=0,max=0;
    void add(double ms) {++count;total+=ms;max=std::max(max,ms);}
    double mean() const {return count?total/count:0;}
};
struct ClockSample {
    const void* renderer=nullptr;
    int column=-1;
    float elapsed=0,interval=0;
};
ClockSample stockClock(const void* renderer) {
    ClockSample result;
    if(!renderer)return result;
    const auto* bytes=static_cast<const unsigned char*>(renderer);
    result.renderer=renderer;
    // 4.03 WorldRenderer::OnUpdate uses this cursor, accumulator and interval.
    std::memcpy(&result.column,bytes+0x15c,sizeof(result.column));
    std::memcpy(&result.elapsed,bytes+0x16c,sizeof(result.elapsed));
    std::memcpy(&result.interval,bytes+0x174,sizeof(result.interval));
    return result;
}
struct MusicTiming {
    bool enabled=false;
    double start=0,lastStart=0,window=0;
    ClockSample before;
    unsigned long20=0,long33=0;
    Timing cadence,update,stockOvershoot,previewLate,previewDispatch;
    Timing stockAdvance,stockPath,stockCachedPath;
    void report() const {
        if(!update.count)return;
        constexpr const char* tag="OSGTMusicTiming";
        __android_log_print(ANDROID_LOG_INFO,tag,
            "frames=%u cadence_avg_ms=%.3f cadence_max_ms=%.3f gt20=%u gt33=%u update_avg_ms=%.3f update_max_ms=%.3f",
            cadence.count,cadence.mean(),cadence.max,long20,long33,update.mean(),update.max);
        __android_log_print(ANDROID_LOG_INFO,tag,
            "stock_observed_column_transitions=%u capped_clock_overshoot_avg_ms=%.3f capped_clock_overshoot_max_ms=%.3f",
            stockOvershoot.count,stockOvershoot.mean(),stockOvershoot.max);
        __android_log_print(ANDROID_LOG_INFO,tag,
            "stock_advance_calls=%u avg_ms=%.3f max_ms=%.3f native_path_calls=%u avg_ms=%.3f max_ms=%.3f cached_path_calls=%u avg_ms=%.3f max_ms=%.3f",
            stockAdvance.count,stockAdvance.mean(),stockAdvance.max,
            stockPath.count,stockPath.mean(),stockPath.max,
            stockCachedPath.count,stockCachedPath.mean(),stockCachedPath.max);
        __android_log_print(ANDROID_LOG_INFO,tag,
            "preview_notes=%u dispatch_late_avg_ms=%.3f dispatch_late_max_ms=%.3f native_audio_avg_ms=%.3f native_audio_max_ms=%.3f",
            previewDispatch.count,previewLate.mean(),previewLate.max,previewDispatch.mean(),previewDispatch.max);
    }
};
MusicTiming timings;
using AdvanceStockSong=void(*)(WorldRenderer*);
// The GNU string value is passed indirectly on ARM64. The original
// resolver reads that object. Borrow it so we never move from or destroy
// a temporary that was constructed by the game's separate C++ runtime.
using ResolveSmartPath=std::string(*)(App*,const std::string&);
AdvanceStockSong advanceStockSong=nullptr;
ResolveSmartPath resolveSmartPath=nullptr;
const void* stockNoteReturnAddress=nullptr;
thread_local bool insideStockSong=false;
thread_local bool traceStockSong=false;
thread_local bool optimizeStockSong=false;
thread_local stock_music::NotePaths stockNotePaths;

void advanceStockSongHook(WorldRenderer* renderer) {
    if (!optimizeStockSong && !traceStockSong) {
        advanceStockSong(renderer);
        return;
    }
    const bool trace=traceStockSong;
    const double start=trace?nowMs():0;
    const bool previousScope=insideStockSong;
    insideStockSong=true;
    advanceStockSong(renderer);
    insideStockSong=previousScope;
    if (trace) timings.stockAdvance.add(nowMs()-start);
}

// The return address identifies the single GetSmartFileName call in PlaySoundAsMusic.
std::string resolveSmartPathHook(App* app,const std::string& path) {
    if (__builtin_return_address(0)!=stockNoteReturnAddress || !insideStockSong ||
        (!optimizeStockSong && !traceStockSong))
        return resolveSmartPath(app,path);
    const bool trace=traceStockSong;
    const double start=trace?nowMs():0;
    bool reused=false;
    auto result=optimizeStockSong
        ? stockNotePaths.resolve(path,[&] {return resolveSmartPath(app,path);},reused)
        : resolveSmartPath(app,path);
    if (trace) (reused?timings.stockCachedPath:timings.stockPath).add(nowMs()-start);
    return result;
}

// Native 4.03 sheet-note audio path. Only resolve ABI-exact exported names;
// do not call the live world's AdvanceSong or edit its music/lock state.
using NativeMusicValueGain=void(*)(GameLogicComponent*,std::string,float);
NativeMusicValueGain nativeNote=nullptr;
std::array<std::array<std::string,14>,35> samplePaths;
bool resolveNativeAudio() {
    auto handle=game::GameHarness::get().getGameHandle();
    if(!handle) return false;
    // Verified Android 4.03 symbol 0xbdeab8. The GNU STL by-value argument
    // has the original indirect AArch64 calling convention.
    nativeNote=reinterpret_cast<NativeMusicValueGain>(dlsym(handle,"_ZN18GameLogicComponent16PlaySoundAsMusicESsf"));
    return nativeNote!=nullptr;
}
void stopAudio() {} // Native one-shot notes finish naturally; never stop the real world's music.
bool prepareAudio() {
    if(preview.placements.empty()) {status="Song does not fit in this world";return false;}
    if(!resolveNativeAudio()) {status="Native music function unavailable";return false;}
    for(int type=1;type<=34;++type) if(music_preview::audible(type))
        for(int row=0;row<14;++row) samplePaths[type][row]=music_preview::samplePath({type,row,100});
    return true;
}
void emit(const std::vector<music_preview::Note>& notes,double due) {
    auto* app=real::GetApp();
    auto* logic=app?app->GetGameLogic():nullptr;
    if(!logic||logic->m_pWorld!=preview.world)return;
    const bool trace=timings.enabled;
    for(const auto& note:notes) {
        const auto& path=samplePaths[note.type][note.row];
        if(path.empty())continue;
        const double start=trace?nowMs():0;
        nativeNote(logic,path,note.volume/100.f);
        if(trace) {
            timings.previewLate.add(start-due);
            timings.previewDispatch.add(nowMs()-start);
        }
    }
}
jstring JNICALL validateSong(JNIEnv* env,jclass,jbyteArray bytes) {
    const auto size=env->GetArrayLength(bytes);
    if(size<12 || static_cast<size_t>(size)>music_library::kMaxFile)
        return env->NewStringUTF("Invalid GMSF file size");
    std::vector<uint8_t> data(static_cast<size_t>(size));
    env->GetByteArrayRegion(bytes,0,size,reinterpret_cast<jbyte*>(data.data()));
    if(env->ExceptionCheck()) return nullptr;
    music_preview::Song song;
    std::string error;
    return music_preview::parse(data,song,error)?nullptr:env->NewStringUTF(error.c_str());
}
jstring JNICALL validateTiles(JNIEnv* env,jclass,jbyteArray bytes) {
    const auto size=env->GetArrayLength(bytes);
    if(size<static_cast<jsize>(tile_layout::headerSize) || size>static_cast<jsize>(tile_layout::maxFile))
        return env->NewStringUTF("Invalid tile layout file size");
    std::vector<uint8_t> data(static_cast<size_t>(size));
    env->GetByteArrayRegion(bytes,0,size,reinterpret_cast<jbyte*>(data.data()));
    if(env->ExceptionCheck())return nullptr;
    tile_layout::Layout layout;
    return tile_layout::decode(data,layout)?nullptr:env->NewStringUTF("Invalid or unsupported tile layout");
}
}
bool installStockMusicOptimization() {
    auto& game=game::GameHarness::get();
    auto* handle=game.getGameHandle();
    if (!handle) return false;
    auto* advance=dlsym(handle,"_ZN13WorldRenderer11AdvanceSongEv");
    auto* resolve=dlsym(handle,"_ZN3App16GetSmartFileNameESs");
    auto* play=dlsym(handle,"_ZN18GameLogicComponent16PlaySoundAsMusicESsf");
    Dl_info info{};
    if (!advance || !resolve || !play || !dladdr(play,&info)) return false;
    const auto base=reinterpret_cast<uintptr_t>(info.dli_fbase);
    if (reinterpret_cast<uintptr_t>(advance)!=base+0xd699e4 ||
        reinterpret_cast<uintptr_t>(resolve)!=base+0xb33238 ||
        reinterpret_cast<uintptr_t>(play)!=base+0xbdeab8) return false;
    constexpr std::array<uint32_t,5> advancePrologue{
        0xd10303ff,0xfd002be8,0xa9066ffc,0xa90767fa,0xa9085ff8};
    constexpr std::array<uint32_t,5> resolvePrologue{
        0xd10243ff,0xa9055ff8,0xa90657f6,0xa9074ff4,0xa9087bfd};
    if (std::memcmp(advance,advancePrologue.data(),advancePrologue.size()*sizeof(uint32_t)) ||
        std::memcmp(resolve,resolvePrologue.data(),resolvePrologue.size()*sizeof(uint32_t))) return false;
    uint32_t callInstruction=0;
    std::memcpy(&callInstruction,reinterpret_cast<const void*>(base+0xbdebe8),sizeof(callInstruction));
    if (callInstruction!=0x97f5e272) return false;

    stockNoteReturnAddress=reinterpret_cast<const void*>(base+0xbdebec);
    game.hookFunction(advance,&advanceStockSongHook,&advanceStockSong);
    if (!advanceStockSong) return false;
    game.hookFunction(resolve,&resolveSmartPathHook,&resolveSmartPath);
    if (!resolveSmartPath) return false;
    game::EventsAPI::get().m_sig_onMapLoaded.connect([](void*,int64_t,int64_t,int64_t) {
        if (optimizeStockSong) stockNotePaths.reset();
    });
    return true;
}

void configureStockMusic(bool optimize,bool trace,const void* world) {
    traceStockSong=trace && world && resolveSmartPath;
    const bool next=optimize && world;
    if (next || optimizeStockSong) stockNotePaths.setWorld(next?world:nullptr);
    optimizeStockSong=next;
}

void timingBegin(bool enabled,const void* renderer) {
    if(!enabled) {
        if(timings.enabled) {timings.report();timings={};}
        return;
    }
    const double start=nowMs();
    if(timings.window && start-timings.window>=10000) {
        timings.report();
        const double last=timings.lastStart;
        timings={};
        timings.lastStart=last;
    }
    if(!timings.window)timings.window=start;
    timings.enabled=true;
    timings.start=start;
    if(timings.lastStart) {
        const double delta=start-timings.lastStart;
        timings.cadence.add(delta);
        timings.long20+=delta>20;
        timings.long33+=delta>33.333;
    }
    timings.lastStart=start;
    timings.before=stockClock(renderer);
}

void timingEnd(const void* renderer) {
    if(!timings.enabled)return;
    timings.update.add(nowMs()-timings.start);
    const auto& before=timings.before;
    if(!renderer || before.renderer!=renderer)return;
    const auto after=stockClock(renderer);
    if(before.column>=0 && after.column>=0 && after.interval>0 && std::isfinite(after.elapsed) &&
       (before.column!=after.column || after.elapsed<before.elapsed))
        timings.stockOvershoot.add(1000*std::max(0.f,after.elapsed));
}

void initialize() {Jni j; j.helper(j.app());}
bool openPicker() {
    Jni j; jobject a=j.app(); jclass c=j.helper(a);
    if(!c) {status="Embedded music helper unavailable";return false;}
    jmethodID m=j.e->GetStaticMethodID(c,"openPicker","(Landroid/content/Context;)Z");
    if(!j.ok()||!m)return false;
    bool r=j.e->CallStaticBooleanMethod(c,m,a);
    if(!j.ok()||!r) {status="Could not open document picker (activity not ready)";return false;}
    status="Select a GMSF or ZIP file";return true;
}
namespace {
const WorldTileMap* sheetMap(const World* world) {
    if(!world || !world->m_mapLoaded) return nullptr;
    const auto& map=world->m_tiles;
    if(!music_export::validGrid(map.m_sizeX,map.m_sizeY) ||
       map.m_tiles.size()!=static_cast<size_t>(map.m_sizeX)*map.m_sizeY) return nullptr;
    return &map;
}
auto tileReader(const WorldTileMap& map) {
    return [&map](int x,int y) {
        const auto& tile=map.m_tiles[static_cast<size_t>(y)*map.m_sizeX+x];
        music_export::Tile result{static_cast<uint16_t>(tile.m_itemBGID)};
        result.hasRack=tile.m_itemID==music_preview::itemId(15);
        if(!result.hasRack || !tile.m_pTileExtra) return result;

        // 4.03 TileExtra::Init maps Audio Rack item type 99 to extra tag 56.
        // AdvanceSong reads the GNU STL pattern and percent volume from these
        // same fields before passing them to PlaySuperMusic.
        const auto* extra=static_cast<const unsigned char*>(tile.m_pTileExtra);
        if(extra[0x08]!=56)return result;
        result.rackPattern=reinterpret_cast<const std::string*>(extra+0x18);
        std::memcpy(&result.rackVolume,extra+0x34,sizeof(int32_t));
        return result;
    };
}
}

bool canExportWorldSheet(const World* world) {
    const auto* map=sheetMap(world);
    return map && music_export::hasSheets(map->m_sizeX,map->m_sizeY,tileReader(*map));
}

void exportWorldSheet(const World* world,const WorldRenderer* renderer) {
    status="World sheet is unavailable";
    const auto* map=sheetMap(world);
    if(!map) return;
    const auto interval=stockClock(renderer && renderer->m_pWorld==world ? renderer : nullptr).interval;
    std::vector<uint8_t> bytes;
    music_export::RackCounts racks;
    if(!music_export::encode(map->m_sizeX,map->m_sizeY,music_export::tempo(interval),
                             tileReader(*map),bytes,status,racks)) {
        const auto report=racks.summary();
        if(!report.empty()) real::LogToConsole("%s. %s.",status.c_str(),report.c_str());
        return;
    }

    Jni j;
    auto app=j.app();
    auto helper=j.helper(app);
    status="Could not start export";
    if(!helper)return;
    auto save=j.e->GetStaticMethodID(helper,"exportSong","(Landroid/content/Context;Ljava/lang/String;[BLjava/lang/String;)Z");
    if(!j.ok() || !save)return;
    const auto length=static_cast<jsize>(bytes.size());
    auto buffer=j.e->NewByteArray(length);
    if(!j.ok() || !buffer)return;
    j.e->SetByteArrayRegion(buffer,0,length,reinterpret_cast<const jbyte*>(bytes.data()));
    if(!j.ok())return;

    std::string name=world->m_name.substr(0,48);
    for(auto& c:name) {
        if(!((c>='A' && c<='Z') || (c>='a' && c<='z') || (c>='0' && c<='9') || c=='-' || c=='_'))
            c='_';
    }
    if(name.empty())name="World";
    auto label=j.e->NewStringUTF(name.c_str());
    if(!j.ok() || !label)return;
    const auto rackSummary=racks.summary();
    auto report=j.e->NewStringUTF(rackSummary.c_str());
    if(!j.ok() || !report)return;
    const bool queued=j.e->CallStaticBooleanMethod(helper,save,app,label,buffer,report);
    if(j.ok()){
        status=queued?"":"Export already queued";
        if(queued && !rackSummary.empty()) real::LogToConsole("%s.",rackSummary.c_str());
    }
}

void refreshSongs() {
    songs.clear(); selected=0;
    const auto dir=folder(); if(dir.empty()) {status="App storage unavailable";return;}
    songs=music_library::list(dir);
    status=music_preview::decimal(songs.size())+" local song(s)";
}
bool deleteSelected(const std::string& expected) {
    if(selected>=songs.size() || songs[selected]!=expected) return false;
    if(!music_library::erase(folder(),expected)) {status="Could not delete imported song";return false;}
    const auto* world=preview.world;
    const size_t replacement=selected;
    clear();
    refreshSongs();
    preview.world=world;
    if(!songs.empty()) select(std::min(replacement,songs.size()-1),world);
    status="Deleted "+expected;
    return true;
}
void clear() {
    if(preview.playing||preparing||preview.world)stopAudio();
    preparing=false;preview.clear();
    songs.clear();selected=0;status.clear();
}
void select(size_t i,const void* world) {
    if(i>=songs.size()||!world)return;
    stopAudio();preparing=false;preview.clear();
    selected=i;preview.world=world;
    if(music_library::load(folder(),songs[i],preview.song,status)) status="Ready";
}
bool place(int width,int height) {
    preview.placements.clear();preview.staffWidth=0;
    if(!music_preview::layout(preview.song,0,0,width,height,preview.placements)) {
        status="Song does not fit in this world";return false;
    }
    preview.staffWidth=width;return true;
}
void setBpm(int value) {
    if(preview.setBpm(std::max(20,std::min(200,value)),nowMs())&&!preview.playing)
        status="Ready";
}
void togglePlayback() {
    if(preview.playing||preparing) {preview.stop();preparing=false;stopAudio();status="Playback stopped";return;}
    if(!preview.world||preview.song.first<0){status="Choose a song first";return;}
    if(prepareAudio()&&preview.start(nowMs()))status="Playing locally";
}
void tick(const void* world) {
    if(preview.world && preview.world!=world) {clear();return;}
    if(!preview.world)return;
    // No separate Android audio pool: native one-shot notes are played by the game.
    const bool wasPlaying=preview.playing;
    const double now=nowMs();
    preview.tick(now,[now](const std::vector<music_preview::Note>& notes) {
        const double step=preview.columnMs();
        const double due=preview.startedMs+std::floor((now-preview.startedMs)/step)*step;
        emit(notes,due);
    });
    if(wasPlaying&&!preview.playing)status="Playback finished";
}
}

namespace tiles_android {
std::vector<std::string> files;
std::string activeFile;
tile_layout::Layout layout;
const World* activeWorld=nullptr;
uint64_t generation=0;
std::string status;

tile_layout::Cell capture(const Tile& tile) {
    tile_layout::Cell cell;
    cell.foreground=tile.m_itemID;
    cell.background=tile.m_itemBGID;
    cell.flags=tile.m_flags;
    cell.visual=tile.m_visual;
    cell.backgroundVisual=tile.m_visualBG;
    const auto* extra=cell.foreground ? static_cast<const unsigned char*>(tile.m_pTileExtra) : nullptr;
    cell.extraTag=extra?extra[8]:0;
    // Exact 4.03 Tile::IsTree uses the extra tag. Bit 0x10 is
    // a growth/render property and does not make other live tiles trees.
    if(cell.extraTag!=4)cell.flags&=~tile_layout::treeFlag;
    const auto& items=real::GetApp()->GetItemInfoManager()->m_itemInfo;
    if(cell.foreground>=items.size() || items[cell.foreground].m_itemID!=cell.foreground) return cell;
    const auto type=items[cell.foreground].m_type;
    if(type!=61 && type!=83) return cell;
    // Exact 4.03 TileExtra::Init and Serialize use tag 23 for display
    // blocks and tag 43 for shelves. Preserve the shelf's serialized order.
    const uint8_t expectedTag=type==61?23:43;
    if(cell.extraTag!=expectedTag) {
        cell.display=tile_layout::Display::Unavailable;
        return cell;
    }
    cell.display=type==61?tile_layout::Display::Block:tile_layout::Display::Shelf;
    if(type==61) std::memcpy(&cell.items[0],extra+0xc,4);
    else {
        constexpr size_t fields[]={0x34,0xc,0x28,0x2c};
        for(size_t i=0;i<4;++i) std::memcpy(&cell.items[i],extra+fields[i],4);
    }
    return cell;
}

bool displayObjects(const World& world,std::vector<tile_layout::DisplayObject>& objects) {
    const auto& map=world.m_tiles;
    // WorldObjectMap's center test adds eight pixels to both stored axes.
    // Only objects inside the exact two native Display Box tile IDs qualify.
    for(const auto& object:world.m_objects.m_objects) {
        const auto x=object.m_vPos.x+8.f,y=object.m_vPos.y+8.f;
        if(!std::isfinite(x) || !std::isfinite(y) || x<0 || y<0 ||
           x>=map.m_sizeX*32.f || y>=map.m_sizeY*32.f)continue;
        const auto index=static_cast<uint32_t>(y/32.f)*map.m_sizeX+static_cast<uint32_t>(x/32.f);
        const auto id=static_cast<uint16_t>(object.m_itemID);
        if(index>=map.m_tiles.size() || !tile_layout::displayBox(map.m_tiles[index].m_itemID) || !id || !object.m_count)continue;
        if(objects.size()==tile_layout::maxObjects)return false;
        objects.push_back({index,id,object.m_count});
    }
    std::sort(objects.begin(),objects.end());
    return true;
}

bool refreshFiles() {
    const auto dir=music_android::folder("tile-layouts");
    if(dir.empty()) return false;
    auto found=music_library::list(dir,".gtiles");
    if(found==files)return false;
    files=std::move(found);
    return true;
}

bool deletePreset(const std::string& filename) {
    if(!music_library::erase(music_android::folder("tile-layouts"),filename,".gtiles")) {
        refreshFiles();
        status="Could not delete saved preset";
        return false;
    }
    if(activeFile==filename)clear();
    refreshFiles();
    status="Deleted "+filename;
    return true;
}

bool apply(size_t index,const World* world) {
    if(index>=files.size() || !world || !world->m_mapLoaded)return false;
    const auto dir=music_android::folder("tile-layouts");
    if(dir.empty())return false;
    const auto path=music_library::path(dir,files[index]);
    struct stat info{};
    if(lstat(path.c_str(),&info)!=0 || !S_ISREG(info.st_mode) ||
       info.st_size<static_cast<off_t>(tile_layout::headerSize) ||
       info.st_size>static_cast<off_t>(tile_layout::maxFile)) {
        status="Tile layout unavailable";
        return false;
    }
    std::ifstream input(path,std::ios::binary);
    std::vector<uint8_t> bytes(static_cast<size_t>(info.st_size));
    tile_layout::Layout loaded;
    if(!input.read(reinterpret_cast<char*>(bytes.data()),bytes.size()) || !tile_layout::decode(bytes,loaded)) {
        status="Invalid tile layout";
        return false;
    }
    // Older portable pixels used the animation frame size as the catalog
    // stride. They can contain neighboring item art. Keep the placements.
    if(loaded.legacySourceArt)loaded.sprites.clear();
    const auto& items=real::GetApp()->GetItemInfoManager()->m_itemInfo;
    std::map<uint32_t,size_t> unavailable;
    const auto missing=tile_layout::unavailableReferences(loaded,[&items,&loaded](uint32_t id) -> int {
        if (id>=tile_layout::errorEmpty || id>=items.size()) return -1;
        const auto& item=items[id];
        if (item.m_itemID!=id || !tile_layout::realItemName(item.m_displayName) ||
            !tile_layout::compatibleIdentity(loaded,id,item.m_type,item.m_displayName)) return -1;
        return item.m_type;
    },[&unavailable](uint32_t id) { ++unavailable[id]; });
    layout=std::move(loaded);
    ++generation;
    activeWorld=world;
    activeFile=files[index];
    status="Previewing "+activeFile;
    if(layout.legacySourceArt)
        real::LogToConsole("Re-export this preset with the updated tile exporter to use corrected portable artwork.");
    if(missing) {
        status+=" ("+music_preview::decimal(unavailable.size())+" IDs lack preview data)";
        real::LogToConsole("Tile layout %s: %u references across %u IDs lack compatible preview data.",
                           layout.name.c_str(),static_cast<unsigned>(missing),static_cast<unsigned>(unavailable.size()));
        std::vector<std::pair<size_t,uint32_t>> byCount;
        for (const auto& entry:unavailable) byCount.emplace_back(entry.second,entry.first);
        std::sort(byCount.rbegin(),byCount.rend());
        const size_t limit=std::min<size_t>(byCount.size(),32);
        for (size_t start=0;start<limit;start+=8) {
            std::string examples;
            for (size_t i=start;i<std::min(start+8,limit);++i) {
                if (i!=start) examples+=", ";
                examples+=music_preview::decimal(byCount[i].second)+" x"+music_preview::decimal(byCount[i].first);
            }
            real::LogToConsole("Missing preview IDs: %s",examples.c_str());
        }
    }
    if(layout.width!=world->m_tiles.m_sizeX || layout.height!=world->m_tiles.m_sizeY)
        real::LogToConsole("Tile preview uses the part of the layout that fits this world.");
    return true;
}

bool openPicker() {
    music_android::Jni j;
    const auto app=j.app();
    const auto helper=j.helper(app);
    if(!helper)return false;
    const auto open=j.e->GetStaticMethodID(helper,"openTilePicker","(Landroid/content/Context;)Z");
    if(!j.ok() || !open)return false;
    const bool queued=j.e->CallStaticBooleanMethod(helper,open,app);
    return j.ok() && queued;
}

bool exportWorld(const World* world) {
    const auto* map=music_android::sheetMap(world);
    if(!map) {status="World layout unavailable";return false;}
    tile_layout::Layout snapshot;
    snapshot.name=tile_layout::safeName(world->m_name);
    snapshot.width=map->m_sizeX;
    snapshot.height=map->m_sizeY;
    snapshot.cells.reserve(map->m_tiles.size());
    std::set<uint16_t> ids;
    auto remember=[&ids](uint32_t id) {
        if(id && id<tile_layout::errorEmpty)ids.insert(static_cast<uint16_t>(id));
    };
    for(const auto& tile:map->m_tiles) {
        const auto cell=capture(tile);
        remember(cell.foreground);
        remember(cell.background);
        for(const auto id:cell.items)remember(id);
        snapshot.cells.push_back(cell);
    }
    if(!displayObjects(*world,snapshot.objects)) {status="Too many displayed stacks to export";return false;}
    for(const auto& object:snapshot.objects)remember(object.item);
    snapshot.hasIdentities=true;
    snapshot.nativeVisuals=true;
    const auto& catalog=real::GetApp()->GetItemInfoManager()->m_itemInfo;
    snapshot.identities.reserve(ids.size());
    for(const auto id:ids) {
        if(id>=catalog.size())continue;
        const auto& item=catalog[id];
        if(item.m_itemID!=id || !tile_layout::realItemName(item.m_displayName))continue;
        snapshot.identities.push_back({id,static_cast<uint16_t>(item.m_type),
            tile_layout::itemNameHash(item.m_displayName),nativeAtlas(id,item)});
    }
    const auto bytes=tile_layout::encode(snapshot);
    status="Could not queue export";
    music_android::Jni j;
    const auto app=j.app();
    const auto helper=j.helper(app);
    if(!helper || bytes.empty())return false;
    const auto save=j.e->GetStaticMethodID(helper,"exportTiles","(Landroid/content/Context;Ljava/lang/String;[B)Z");
    if(!j.ok() || !save)return false;
    const auto name=j.e->NewStringUTF(snapshot.name.c_str());
    if(!j.ok() || !name)return false;
    const auto data=j.e->NewByteArray(static_cast<jsize>(bytes.size()));
    if(!j.ok() || !data)return false;
    j.e->SetByteArrayRegion(data,0,static_cast<jsize>(bytes.size()),reinterpret_cast<const jbyte*>(bytes.data()));
    if(!j.ok())return false;
    const bool queued=j.e->CallStaticBooleanMethod(helper,save,app,name,data);
    if(!j.ok())return false;
    status=queued?"Saving layout":"An export is already queued";
    return queued;
}

void clear() {
    if(activeWorld) {
        activeWorld=nullptr;
        activeFile.clear();
        layout={};
        ++generation;
        status.clear();
    }
}
}
