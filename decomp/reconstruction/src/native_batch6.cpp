#include "gt403/native_batch6.hpp"
#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <stdexcept>
namespace gt403 {
namespace {
std::string cstring(const std::string& s){return std::string(s.c_str());}
std::int32_t signed_word(std::uint32_t w) noexcept {
    return w<=0x7fffffffu?static_cast<std::int32_t>(w):static_cast<std::int32_t>(static_cast<std::int64_t>(w)-0x100000000LL);
}
std::int32_t trunc_s32(float f) noexcept {
    if(std::isnan(f))return 0;
    if(f>=2147483648.f)return std::numeric_limits<std::int32_t>::max();
    if(f<=-2147483648.f)return std::numeric_limits<std::int32_t>::min();
    return static_cast<std::int32_t>(f);
}
float max_one(float x) noexcept {return std::isnan(x)?x:std::max(x,1.f);}
float range(std::int32_t value,unsigned add) noexcept {
    return static_cast<float>(signed_word(static_cast<std::uint32_t>(value)+add))*32.f;
}
}
CachedAudioSound* NativeAudioPlayback::find(const std::string& name){
    for(auto& e:state.cache)if(e.filename==name)return &e;
    return nullptr;
}
void NativeAudioPlayback::convert(std::string& name,bool music){
    if(bridge.extension(name)=="mp3"){
        name=bridge.modify_extension(name,"ogg");
        bridge.replace("/mp3","/ogg",name);
        if(music)name=bridge.modify_extension(name,"ogg");
    }else if(bridge.extension(name)=="wav"){
        name=bridge.modify_extension(name,"ogg");
        if(!bridge.file_exists(name))name=bridge.modify_extension(name,"wav");
    }
}
void NativeAudioPlayback::Preload(std::string name,bool loop,bool music,bool add_base,bool){
    if(music)return;
    const auto prefix=add_base?bridge.base_path():std::string{};
    // The lookup always prepends the base path, but the cached name is the original argument.
    if(find(cstring(bridge.base_path()+name)))return;
    CachedAudioSound sound;
    sound.filename=name;
    convert(name,false);
    if(bridge.has_java_env()){
        bridge.prepare("sound_load","(Ljava/lang/String;)I");
        sound.id=static_cast<std::uint32_t>(bridge.sound_load(cstring(prefix+name)));
    }
    if(!sound.id){bridge.load_error(cstring(prefix+name));return;}
    sound.loop=loop;
    state.cache.push_back(std::move(sound));
}
std::uint64_t NativeAudioPlayback::Play(std::string name,bool loop,bool music,bool add_base,bool last){
    if(!state.sound_enabled&&!music)return 0;
    if(!state.music_enabled&&music){
        state.last_loop=loop;state.last_music=name;return 0;
    }
    if(music){
        if(state.last_loop==loop&&state.last_music==name&&state.last_loop&&bridge.is_playing(state.music_channel))
            return state.music_channel;
        bridge.stop_music();
    }
    if(name.empty())return 0;
    if(music){
        const auto prefix=add_base?bridge.base_path():std::string{};
        state.last_music=name;state.last_loop=loop;
        convert(name,true);
        if(bridge.has_java_env()){
            bridge.prepare("music_play","(Ljava/lang/String;Z)V");
            bridge.music_play(cstring(prefix+name),loop);
        }
        bridge.set_music_volume(state.music_volume);
        return state.music_channel;
    }
    auto* entry=find(name);
    if(!entry){
        Preload(name,loop,false,add_base,last);
        entry=find(name);
        if(!entry){bridge.cache_error(cstring(name));return 0;}
    }
    if(!bridge.has_java_env())return 0;
    bridge.prepare("sound_play","(IFFIIF)I");
    const float gain=state.master*state.default_sound_gain;
    const auto result=bridge.sound_play(entry->id,gain,gain,0,loop?-1:0,1.f);
    if(result)return static_cast<std::uint64_t>(static_cast<std::int64_t>(result));
    bridge.send_game(15,name,50,0);
    return 0;
}
void NativeAudioPlayback::SetMusicEnabled(bool enabled){
    if(state.music_enabled==enabled)return;
    state.music_enabled=enabled;
    if(enabled){
        if(!state.last_music.empty())Play(state.last_music,state.last_loop,true,true,false);
    }else bridge.stop_music();
}
void NativeAudioPlayback::SetFrequency(std::uint64_t handle,int frequency){
    if(!bridge.has_java_env())return;
    float rate=static_cast<float>(frequency)/22050.f;
    rate=static_cast<float>(std::min(static_cast<double>(rate),2.0));
    rate=static_cast<float>(std::max(static_cast<double>(rate),.5));
    // Method strings below are represented by their semantic operation.
    // The platform adapter resolves the exact method from this operation.
    bridge.prepare("sound_frequency","(IF)V");
    bridge.sound_frequency(static_cast<std::uint32_t>(handle),rate);
}
void NativeAudioPlayback::SetPan(std::uint64_t handle,float pan){
    if(!handle||!bridge.has_java_env())return;
    bridge.prepare("sound_pan","(IFF)V");
    const float master=state.master;
    bridge.sound_pan(static_cast<std::uint32_t>(handle),max_one(1.f-pan)*master,max_one(pan+1.f)*master);
}
float GetMaxZoom() noexcept{return 8.8f;}
float GetPunchRange(std::int32_t v) noexcept{return range(v,2);}
float GetBuildRange(std::int32_t v) noexcept{return range(v,2);}
float GetArchitectRange(std::int32_t v) noexcept{return range(v,8);}
std::uint64_t GetTileAtWorldPos(const MapFields& m,Vec2 v) noexcept{
    if(v.x<0.f||v.y<0.f)return 0;
    return GetTileSafe(m,trunc_s32(v.x*.03125f),trunc_s32(v.y*.03125f));
}
int PickNoteFromY(int y,int offset,bool drum){
    constexpr std::array<int,14> notes{24,22,20,18,17,15,13,12,10,8,6,5,3,1};
    const int row=y%14;
    if(row<0)throw std::out_of_range("native note table index outside verified range");
    const auto delta=static_cast<std::uint32_t>(offset);
    const int note=std::clamp(signed_word(static_cast<std::uint32_t>(notes[static_cast<std::size_t>(row)])+delta),0,25);
    if(!drum)return note;
    const std::uint32_t z=static_cast<std::uint32_t>(row)+delta;
    const std::uint32_t k=static_cast<std::uint32_t>(std::max(signed_word(z),0))+6u;
    return static_cast<int>((k-((k-z)%7u))%7u);
}
Vec2 FetchCrabOnMountOffset(int item) noexcept{
    switch(item){
        case 3450:case 3458:return {0.f,-8.64f};
        case 3452:return {-1.6f,-4.8f};
        case 3454:case 3456:case 3460:return {0.f,-3.2f};
        default:return {0.f,0.f};
    }
}
void RenderMusicBlockOverlay(int index,MusicOverlayBridge& b){
    const int width=b.get_map_width();
    b.get_map_again();
    int row=0;
    if(width!=0){
        if(index==std::numeric_limits<int>::min()&&width==-1)row=index;
        else row=index/width;
    }
    const auto col=signed_word(static_cast<std::uint32_t>(index)-static_cast<std::uint32_t>(row)*static_cast<std::uint32_t>(width));
    const auto pos=b.world_to_screen({static_cast<float>(col)*32.f,static_cast<float>(row)*32.f});
    const auto scale=b.camera_scale();
    b.draw_filled_rect(pos,{scale.x*32.f,scale.y*448.f},0xffffff20u,0.f,{0.f,0.f});
}
void OnMemoryWarning(const std::function<void(const std::string&)>& log){log("Got memory warning");}
}
