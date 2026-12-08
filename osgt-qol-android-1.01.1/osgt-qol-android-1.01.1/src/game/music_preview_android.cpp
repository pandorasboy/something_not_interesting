#include "music_preview_android.hpp"
#include "game/game.hpp"
#include <chrono>
#include <dirent.h>
#include <fstream>
#include <set>
#include <sys/stat.h>
#include <mutex>
#include <unistd.h>
#include <fcntl.h>
#include "music_preview_dex.hpp"

namespace music_android {
music_preview::Preview preview;
std::vector<Entry> songs;
size_t selected=0;
int originX=0, originY=0;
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
void stopAudio() {
    Jni j; jobject a=j.app(); jclass c=j.helper(a); if(!c)return;
    jmethodID m=j.e->GetStaticMethodID(c,"stopAudio","()V");
    if(j.ok()&&m) {j.e->CallStaticVoidMethod(c,m);j.ok();}
}
bool prepareAudio() {
    std::set<std::string> paths;
    for(const auto& col:preview.song.columns) for(const auto& note:col) {
        auto path=music_preview::samplePath(note);
        if(!path.empty()) paths.insert(path);
    }
    if(paths.empty()) {status="No playable notes";return false;}
    Jni j; jobject a=j.app(); jclass c=j.helper(a);
    if(!c) {status="Embedded music helper unavailable";return false;}
    jclass sc=j.e->FindClass("java/lang/String");
    if(!j.ok()||!sc) return false;
    jobjectArray arr=j.e->NewObjectArray(static_cast<jsize>(paths.size()),sc,nullptr);
    if(!j.ok()||!arr)return false;
    jsize i=0;
    for(const auto& p:paths) {
        jstring s=j.e->NewStringUTF(p.c_str());
        if(!j.ok()||!s)return false;
        j.e->SetObjectArrayElement(arr,i++,s);j.e->DeleteLocalRef(s);
        if(!j.ok())return false;
    }
    jmethodID m=j.e->GetStaticMethodID(c,"prepareAudio","(Landroid/content/Context;[Ljava/lang/String;)Z");
    if(!j.ok()||!m)return false;
    const bool result=j.e->CallStaticBooleanMethod(c,m,a,arr);
    if(!j.ok()||!result) {status="Audio samples unavailable";return false;}
    return true;
}
int audioReady() {
    Jni j; jclass c=j.helper(j.app());if(!c)return -1;
    jmethodID m=j.e->GetStaticMethodID(c,"audioReady","()I");
    if(!j.ok()||!m)return -1;
    const int r=j.e->CallStaticIntMethod(c,m);
    return j.ok()?r:-1;
}
void emit(const std::vector<music_preview::Note>& notes) {
    if(notes.empty())return;
    Jni j; jclass c=j.helper(j.app());if(!c)return;
    jmethodID m=j.e->GetStaticMethodID(c,"playNote","(Ljava/lang/String;F)V");
    if(!j.ok()||!m)return;
    for(const auto& note:notes) {
        const auto p=music_preview::samplePath(note);if(p.empty())continue;
        jstring s=j.e->NewStringUTF(p.c_str());if(!j.ok()||!s)return;
        j.e->CallStaticVoidMethod(c,m,s,note.volume/100.0f);
        j.e->DeleteLocalRef(s);if(!j.ok())return;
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
    preparing=false;preview.clear();originX=originY=0;
    songs.clear();selected=0;status.clear();
}
void select(size_t i,const void* world) {
    if(i>=songs.size()||!world)return;
    stopAudio();preparing=false;preview.clear();
    selected=i;preview.world=world;preview.song=songs[i].song;
    status=music_preview::decimal(preview.song.bpm)+" BPM";
}
bool place(int x,int y,int width,int height) {
    if(!music_preview::layout(preview.song,x,y,width,height,preview.placements)) {
        status="Song does not fit at those coordinates";return false;
    }
    originX=x;originY=y;status="Sheet origin set";return true;
}
void togglePlayback() {
    if(preview.playing||preparing) {preview.stop();preparing=false;stopAudio();status="Playback stopped";return;}
    if(!preview.world||preview.song.first<0){status="Choose a song first";return;}
    if(prepareAudio()) {preparing=true;status="Loading local notes";}
}
void tick(const void* world) {
    if(preview.world && preview.world!=world) {clear();return;}
    if(!preview.world)return;
    if(preparing) {
        int state=audioReady();
        if(state==0)return;
        preparing=false;
        if(state<0||!preview.start(nowMs())) {stopAudio();status="Could not start local playback";return;}
        status="Playing locally";
    }
    const bool wasPlaying=preview.playing;
    preview.tick(nowMs(),emit);
    if(wasPlaying&&!preview.playing)status="Playback finished";
}
}
