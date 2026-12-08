#include "music_preview_android.hpp"
#include "game/game.hpp"
#include <chrono>
#include <dirent.h>
#include <fstream>
#include <set>
#include <sys/stat.h>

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
        jclass ac=e->GetObjectClass(a);
        jmethodID get=e->GetMethodID(ac,"getClassLoader","()Ljava/lang/ClassLoader;");
        if(!ok()||!get) return nullptr;
        jobject loader=e->CallObjectMethod(a,get);
        if(!ok()||!loader) return nullptr;
        jclass lc=e->GetObjectClass(loader);
        jmethodID load=e->GetMethodID(lc,"loadClass","(Ljava/lang/String;)Ljava/lang/Class;");
        if(!ok()||!load) return nullptr;
        auto c=static_cast<jclass>(e->CallObjectMethod(loader,load,e->NewStringUTF(kHelper)));
        return ok()?c:nullptr;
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
    if(!c) {status="Install MusicImportActivity in the APK";return false;}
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
bool openPicker() {
    Jni j; jobject a=j.app(); jclass c=j.helper(a);
    if(!c) {status="Install MusicImportActivity in the APK";return false;}
    jmethodID m=j.e->GetStaticMethodID(c,"openPicker","(Landroid/content/Context;)Z");
    if(!j.ok()||!m)return false;
    bool r=j.e->CallStaticBooleanMethod(c,m,a);
    if(!j.ok()||!r) {status="Could not open document picker";return false;}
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
    status=std::to_string(songs.size())+" local song(s)";
    if(invalid)status+="; "+std::to_string(invalid)+" invalid file(s)";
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
    status=std::to_string(preview.song.bpm)+" BPM";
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
