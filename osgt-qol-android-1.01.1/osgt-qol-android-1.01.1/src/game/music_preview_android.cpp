#include "music_preview_android.hpp"
#include "game/game.hpp"
#include "game/signatures.hpp"
#include "game/struct/components/gamelogic.hpp"
#include <chrono>
#include <dirent.h>
#include <fstream>
#include <set>
#include <sys/stat.h>
#include <mutex>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include "music_preview_dex.hpp"

namespace music_android {
music_preview::Preview preview;
std::vector<Entry> songs;
size_t selected=0;
std::string status;
bool preparing=false;
namespace {
constexpr const char* kHelper="com.osgtqol.music.MusicImportActivity";
constexpr size_t kMaxFile=12+168*4096+9;
constexpr size_t kMaxSongs=64;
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
        jmethodID install=e->GetStaticMethodID(c,"install","(Landroid/content/Context;)V");
        if(!ok()||!install)return nullptr;
        e->CallStaticVoidMethod(c,install,a);
        if(!ok())return nullptr;
        helperClass=static_cast<jclass>(e->NewGlobalRef(c));
        return ok()?helperClass:nullptr;
    }
};
std::string folder() {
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
    return result+"/music-preview/";
}
double nowMs() {
    return std::chrono::duration<double,std::milli>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
// Native 4.03 sheet-note audio path. Only resolve ABI-exact exported names;
// do not call the live world's AdvanceSong or edit its music/lock state.
using NativeMusicRefGain=void(*)(GameLogicComponent*,const std::string&,float);
using NativeMusicValueGain=void(*)(GameLogicComponent*,std::string,float);
using NativeMusicRef=void(*)(GameLogicComponent*,const std::string&);
using NativeMusicValue=void(*)(GameLogicComponent*,std::string);
using NativeMusicCStrGain=void(*)(GameLogicComponent*,const char*,float);
using NativeMusicCStr=void(*)(GameLogicComponent*,const char*);
NativeMusicRefGain nativeRefGain=nullptr;
NativeMusicValueGain nativeValueGain=nullptr;
NativeMusicRef nativeRef=nullptr;
NativeMusicValue nativeValue=nullptr;
NativeMusicCStrGain nativeCStrGain=nullptr;
NativeMusicCStr nativeCStr=nullptr;
bool resolveNativeAudio() {
    void* handle=game::GameHarness::get().getGameHandle();
    if(!handle)return false;
    nativeRefGain=reinterpret_cast<NativeMusicRefGain>(dlsym(handle,"_ZN18GameLogicComponent16PlaySoundAsMusicERKSsf"));
    nativeValueGain=reinterpret_cast<NativeMusicValueGain>(dlsym(handle,"_ZN18GameLogicComponent16PlaySoundAsMusicESsf"));
    nativeRef=reinterpret_cast<NativeMusicRef>(dlsym(handle,"_ZN18GameLogicComponent16PlaySoundAsMusicERKSs"));
    nativeValue=reinterpret_cast<NativeMusicValue>(dlsym(handle,"_ZN18GameLogicComponent16PlaySoundAsMusicESs"));
    nativeCStrGain=reinterpret_cast<NativeMusicCStrGain>(dlsym(handle,"_ZN18GameLogicComponent16PlaySoundAsMusicEPKcf"));
    nativeCStr=reinterpret_cast<NativeMusicCStr>(dlsym(handle,"_ZN18GameLogicComponent16PlaySoundAsMusicEPKc"));
    return nativeRefGain||nativeValueGain||nativeRef||nativeValue||nativeCStrGain||nativeCStr;
}
void stopAudio() {} // Native one-shot notes finish naturally; never stop the real world's music.
bool prepareAudio() {
    if(preview.placements.empty()) {status="Song does not fit in this world";return false;}
    if(!resolveNativeAudio()) {status="Native music function unavailable";return false;}
    return true;
}
void emit(const std::vector<music_preview::Note>& notes) {
    auto* app=real::GetApp();
    auto* logic=app?app->GetGameLogic():nullptr;
    if(!logic||logic->m_pWorld!=preview.world)return;
    for(const auto& note:notes) {
        const auto p=music_preview::samplePath(note);if(p.empty())continue;
        const float gain=note.volume/100.f;
        if(nativeRefGain)nativeRefGain(logic,p,gain);
        else if(nativeValueGain)nativeValueGain(logic,p,gain);
        else if(nativeCStrGain)nativeCStrGain(logic,p.c_str(),gain);
        else if(nativeRef)nativeRef(logic,p);
        else if(nativeValue)nativeValue(logic,p);
        else if(nativeCStr)nativeCStr(logic,p.c_str());
    }
}
bool extension(const std::string& name) {
    if(name.size()<5)return false;
    std::string ext=name.substr(name.size()-5);
    for(char& c:ext)if(c>='A'&&c<='Z')c+=32;
    return ext==".gmsf";
}
}
void initialize() {Jni j; j.helper(j.app());}
bool prepareStockMixer(const std::vector<std::pair<std::string,std::string>>& files) {
    Jni j;auto a=j.app();auto c=j.helper(a);if(!c||!j.ok())return false;
    auto strings=j.e->FindClass("java/lang/String");if(!j.ok()||!strings)return false;
    auto keys=j.e->NewObjectArray(files.size(),strings,nullptr);
    auto paths=j.e->NewObjectArray(files.size(),strings,nullptr);
    if(!j.ok()||!keys||!paths)return false;
    for(size_t i=0;i<files.size();++i) {
        auto k=j.e->NewStringUTF(files[i].first.c_str()),p=j.e->NewStringUTF(files[i].second.c_str());
        if(!j.ok()||!k||!p)return false;
        j.e->SetObjectArrayElement(keys,i,k);j.e->SetObjectArrayElement(paths,i,p);
        j.e->DeleteLocalRef(k);j.e->DeleteLocalRef(p);
        if(!j.ok())return false;
    }
    auto m=j.e->GetStaticMethodID(c,"prepareStock","(Landroid/content/Context;[Ljava/lang/String;[Ljava/lang/String;)Z");
    if(!j.ok()||!m)return false;
    bool ready=j.e->CallStaticBooleanMethod(c,m,a,keys,paths);return j.ok()&&ready;
}
int stockMixerState() {
    Jni j;if(!helperClass||!j.ok())return -1;
    static jmethodID m=j.e->GetStaticMethodID(helperClass,"stockState","()I");
    if(!j.ok()||!m)return -1;
    int result=j.e->CallStaticIntMethod(helperClass,m);return j.ok()?result:-1;
}
bool queueStockNote(const std::string& key,float gain,int delayMs) {
    Jni j;if(!helperClass||!j.ok())return false;
    static jmethodID m=j.e->GetStaticMethodID(helperClass,"queueStock","(Ljava/lang/String;FI)Z");
    if(!j.ok()||!m)return false;
    auto name=j.e->NewStringUTF(key.c_str());if(!j.ok()||!name)return false;
    bool result=j.e->CallStaticBooleanMethod(helperClass,m,name,gain,delayMs);return j.ok()&&result;
}
void stopStockMixer() {
    Jni j;if(!helperClass||!j.ok())return;
    static jmethodID m=j.e->GetStaticMethodID(helperClass,"stopStock","()V");
    if(!j.ok()||!m)return;
    j.e->CallStaticVoidMethod(helperClass,m);j.ok();
}
bool openPicker() {
    Jni j; jobject a=j.app(); jclass c=j.helper(a);
    if(!c) {status="Embedded music helper unavailable";return false;}
    jmethodID m=j.e->GetStaticMethodID(c,"openPicker","(Landroid/content/Context;)Z");
    if(!j.ok()||!m)return false;
    bool r=j.e->CallStaticBooleanMethod(c,m,a);
    if(!j.ok()||!r) {status="Could not open document picker (activity not ready)";return false;}
    status="Select a GMSF file";return true;
}
void refreshSongs() {
    songs.clear(); selected=0;
    const auto dir=folder(); if(dir.empty()) {status="App storage unavailable";return;}
    DIR* d=opendir(dir.c_str()); if(!d) {status="Import a song from Options first";return;}
    std::vector<std::string> names;
    while(auto* ent=readdir(d)) {
        std::string name(ent->d_name); if(extension(name))names.push_back(name);
    }
    closedir(d);
    std::sort(names.begin(),names.end());
    size_t invalid=0;
    for(const auto& name:names) {
        if(songs.size()>=kMaxSongs)break;
        auto path=dir+name;struct stat st{};
        if(lstat(path.c_str(),&st)!=0||!S_ISREG(st.st_mode)||st.st_size<12||static_cast<size_t>(st.st_size)>kMaxFile){++invalid;continue;}
        std::ifstream f(path,std::ios::binary);
        std::vector<uint8_t> b(static_cast<size_t>(st.st_size));
        if(!f.read(reinterpret_cast<char*>(b.data()),b.size())){++invalid;continue;}
        music_preview::Song song; std::string err;
        if(!music_preview::parse(b,song,err)){++invalid;continue;}
        songs.push_back({name,std::move(song)});
    }
    status=music_preview::decimal(songs.size())+" local song(s)";
    if(invalid)status+="; "+music_preview::decimal(invalid)+" invalid file(s)";
}
void clear() {
    if(preview.playing||preparing||preview.world)stopAudio();
    preparing=false;preview.clear();
    songs.clear();selected=0;status.clear();
}
void select(size_t i,const void* world) {
    if(i>=songs.size()||!world)return;
    stopAudio();preparing=false;preview.clear();
    selected=i;preview.world=world;preview.song=songs[i].song;
    status="Ready";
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
    preview.tick(nowMs(),emit);
    if(wasPlaying&&!preview.playing)status="Playback finished";
}
}
