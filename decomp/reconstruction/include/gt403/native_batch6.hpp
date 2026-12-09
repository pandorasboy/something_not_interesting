#pragma once
#include "gt403/world.hpp"
#include <list>
#include <string>
namespace gt403 {
// Semantic fields, not the original Android C++ ABI.
struct CachedAudioSound {std::uint32_t id=0;std::string filename;bool loop=false;};
struct NativeAudioPlaybackState {
    std::string last_music;
    bool last_loop=false,music_enabled=true,sound_enabled=true;
    std::uint64_t music_channel=0;
    float music_volume=1,master=1,default_sound_gain=1;
    std::list<CachedAudioSound> cache;
};
struct NativeAudioPlaybackBridge {
    virtual ~NativeAudioPlaybackBridge()=default;
    virtual std::string base_path()=0;
    virtual std::string extension(const std::string&)=0;
    virtual std::string modify_extension(const std::string&,const std::string&)=0;
    virtual void replace(const std::string&,const std::string&,std::string&)=0;
    virtual bool file_exists(const std::string&)=0;
    virtual bool has_java_env()=0;
    // JNI class and method resolution is delegated, before reading call arguments.
    virtual void prepare(const char* method,const char* signature)=0;
    virtual std::int32_t sound_load(const std::string&)=0;
    virtual std::int32_t sound_play(std::uint32_t,float,float,int,int,float)=0;
    virtual void music_play(const std::string&,bool)=0;
    virtual void sound_frequency(std::uint32_t,float)=0;
    virtual void sound_pan(std::uint32_t,float,float)=0;
    virtual void load_error(const std::string&)=0;
    virtual void cache_error(const std::string&)=0;
    virtual void send_game(int,const std::string&,int,int)=0;
    virtual void stop_music()=0;
    virtual bool is_playing(std::uint64_t)=0;
    virtual void set_music_volume(float)=0;
};
class NativeAudioPlayback {
public:
    NativeAudioPlayback(NativeAudioPlaybackState& s,NativeAudioPlaybackBridge& b):state(s),bridge(b){}
    virtual ~NativeAudioPlayback()=default;
    virtual void Preload(std::string name,bool loop,bool music,bool add_base,bool last);
    virtual std::uint64_t Play(std::string name,bool loop,bool music,bool add_base,bool last);
    void SetMusicEnabled(bool);
    void SetFrequency(std::uint64_t,int);
    void SetPan(std::uint64_t,float);
protected:
    NativeAudioPlaybackState& state;
    NativeAudioPlaybackBridge& bridge;
private:
    CachedAudioSound* find(const std::string&);
    void convert(std::string&,bool music);
};
float GetMaxZoom() noexcept;
float GetPunchRange(std::int32_t field_2cc) noexcept;
float GetBuildRange(std::int32_t field_2d0) noexcept;
float GetArchitectRange(std::int32_t field_2d0) noexcept;
std::uint64_t GetTileAtWorldPos(const MapFields&,Vec2) noexcept;
// Native table lookup requires a nonnegative remainder y % 14.
int PickNoteFromY(int y,int offset,bool drum);
Vec2 FetchCrabOnMountOffset(int item) noexcept;
struct MusicOverlayBridge {
    virtual ~MusicOverlayBridge()=default;
    virtual int get_map_width()=0;
    virtual void get_map_again()=0;
    virtual Vec2 world_to_screen(Vec2)=0;
    virtual Vec2 camera_scale()=0;
    virtual void draw_filled_rect(Vec2,Vec2,std::uint32_t,float,Vec2)=0;
};
void RenderMusicBlockOverlay(int index,MusicOverlayBridge&);
void OnMemoryWarning(const std::function<void(const std::string&)>&);
}
