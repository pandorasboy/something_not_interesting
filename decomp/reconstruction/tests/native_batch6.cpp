#include "gt403/native_batch6.hpp"
#include <iostream>
#include <cstdlib>
#include <cmath>
#include <limits>
#include <vector>
using namespace gt403;
#define C(e) do{if(!(e)){std::cerr<<__LINE__<<": " #e <<'\n';std::exit(1);}}while(false)
struct Bridge:NativeAudioPlaybackBridge{
    std::vector<std::string> events;std::string path;bool env=true,exists=false,playing=false;
    int load_result=7,play_result=9;std::uint32_t id=0;float left=0,right=0;int loops=0;
    std::string base_path()override{events.push_back("base");return "/base/";}
    std::string extension(const std::string& s)override{events.push_back("extension");return s.substr(s.find_last_of('.')+1);}
    std::string modify_extension(const std::string& s,const std::string& ext)override{events.push_back("modify:"+ext);return s.substr(0,s.find_last_of('.')+1)+ext;}
    void replace(const std::string& from,const std::string& to,std::string& s)override{events.push_back("replace");auto p=s.find(from);if(p!=std::string::npos)s.replace(p,from.size(),to);}
    bool file_exists(const std::string& s)override{events.push_back("exists:"+s);return exists;}
    bool has_java_env()override{events.push_back("env");return env;}
    void prepare(const char* n,const char* signature)override{events.push_back(n);const std::string method=n;if(method=="sound_set_rate")C(std::string(signature)=="(IF)V");if(method=="sound_set_vol")C(std::string(signature)=="(IFF)V");}
    std::int32_t sound_load(const std::string& s)override{path=s;return load_result;}
    std::int32_t sound_play(std::uint32_t i,float l,float r,int priority,int loop,float rate)override{id=i;left=l;right=r;loops=loop;C(priority==0&&rate==1.f);return play_result;}
    void music_play(const std::string& s,bool)override{path=s;}
    void sound_frequency(std::uint32_t h,float f)override{id=h;left=f;}
    void sound_pan(std::uint32_t h,float l,float r)override{id=h;left=l;right=r;}
    void load_error(const std::string& s)override{events.push_back("load_error:"+s);}
    void cache_error(const std::string& s)override{events.push_back("cache_error:"+s);}
    void send_game(int t,const std::string& s,int d,int timer)override{C(t==15&&d==50&&timer==0);events.push_back("retry:"+s);}
    void stop_music()override{events.push_back("stop");}
    bool is_playing(std::uint64_t)override{events.push_back("playing");return playing;}
    void set_music_volume(float f)override{left=f;events.push_back("volume");}
};
struct Overlay:MusicOverlayBridge{
    int calls=0;Vec2 pos{},size{};
    int get_map_width()override{C(calls++==0);return 10;}
    void get_map_again()override{C(calls++==1);}
    Vec2 world_to_screen(Vec2 p)override{C(calls++==2);return {p.x+1,p.y+2};}
    Vec2 camera_scale()override{C(calls++==3);return {2,3};}
    void draw_filled_rect(Vec2 p,Vec2 s,std::uint32_t color,float angle,Vec2 offset)override{C(calls++==4&&color==0xffffff20u&&angle==0&&offset.x==0&&offset.y==0);pos=p;size=s;}
};
int main(){
    NativeAudioPlaybackState s;Bridge b;NativeAudioPlayback a(s,b);
    s.music_channel=42;s.master=.5f;s.default_sound_gain=.4f;s.music_volume=.75f;
    a.Preload("music.mp3",true,true,true,false);C(b.events.empty());
    a.Preload("fx/mp3/a.mp3",true,false,true,false);
    C(b.path=="/base/fx/ogg/a.ogg"&&s.cache.size()==1&&s.cache.front().filename=="fx/mp3/a.mp3"&&s.cache.front().loop);
    C(b.events[0]=="base"&&b.events[1]=="base"&&b.events[2]=="extension");
    b.events.clear();C(a.Play("fx/mp3/a.mp3",true,false,false,false)==9);
    C(b.id==7&&b.left==.2f&&b.right==.2f&&b.loops==-1);
    b.play_result=-3;C(a.Play("fx/mp3/a.mp3",false,false,false,false)==static_cast<std::uint64_t>(-3));
    b.play_result=0;C(a.Play("fx/mp3/a.mp3",false,false,false,false)==0&&b.events.back()=="retry:fx/mp3/a.mp3");
    b.events.clear();a.Preload("a.wav",false,false,false,false);
    C(b.path=="a.wav"&&b.events[0]=="base"&&b.events[3]=="modify:ogg"&&b.events[4]=="exists:a.ogg");
    b.events.clear();s.cache.push_back({11,"/base/already.ogg",false});
    a.Preload("already.ogg",false,false,false,false);C(b.events.size()==1&&b.events[0]=="base");
    b.events.clear();C(a.Play("song.mp3",true,true,true,false)==42&&b.path=="/base/song.ogg");
    C(b.events.front()=="stop"&&b.events.back()=="volume"&&s.last_music=="song.mp3"&&b.left==.75f);
    b.playing=true;b.events.clear();C(a.Play("song.mp3",true,true,true,false)==42&&b.events==std::vector<std::string>{"playing"});
    a.SetMusicEnabled(false);C(!s.music_enabled&&b.events.back()=="stop");
    b.events.clear();C(a.Play("new.wav",false,true,false,false)==0&&s.last_music=="new.wav"&&b.events.empty());
    a.SetMusicEnabled(true);C(s.music_enabled&&b.path=="/base/new.wav");
    b.env=false;b.events.clear();C(a.Play("other.ogg",false,true,false,false)==42&&b.events.back()=="volume");
    b.events.clear();a.Preload("fail.ogg",false,false,false,false);C(b.events.back()=="load_error:fail.ogg");
    s.sound_enabled=false;b.events.clear();C(a.Play("a.wav",false,false,false,false)==0&&b.events.empty());
    b.env=true;a.SetFrequency(0,0);C(b.id==0&&b.left==.5f);
    a.SetFrequency(0x100000001ull,100000);C(b.id==1&&b.left==2.f);
    a.SetFrequency(1,22050);C(b.left==1.f&&b.events.back()=="sound_set_rate");
    a.SetPan(1,.5f);C(b.left==.5f&&b.right==.75f&&b.events.back()=="sound_set_vol");
    a.SetPan(1,-.5f);C(b.left==.75f&&b.right==.5f);
    a.SetPan(1,std::numeric_limits<float>::quiet_NaN());C(std::isnan(b.left)&&std::isnan(b.right));
    C(GetMaxZoom()==8.8f&&GetPunchRange(3)==160.f&&GetBuildRange(-2)==0.f&&GetArchitectRange(1)==288.f);
    MapFields map{3,2,1000,1000+6*152};
    C(GetTileAtWorldPos(map,{33.f,33.f})==1608);
    C(GetTileAtWorldPos(map,{-1.f,0.f})==0&&GetTileAtWorldPos(map,{96.f,0.f})==0);
    C(GetTileAtWorldPos(map,{std::numeric_limits<float>::quiet_NaN(),0.f})==1000);
    C(PickNoteFromY(0,0,false)==24&&PickNoteFromY(13,-3,false)==0&&PickNoteFromY(14,100,false)==25);
    C(PickNoteFromY(0,0,true)==0&&PickNoteFromY(13,0,true)==6);
    auto v=FetchCrabOnMountOffset(3452);C(v.x==-1.6f&&v.y==-4.8f);
    C(FetchCrabOnMountOffset(3450).y==-8.64f&&FetchCrabOnMountOffset(3460).y==-3.2f&&FetchCrabOnMountOffset(3451).y==0);
    Overlay o;RenderMusicBlockOverlay(23,o);C(o.calls==5&&o.pos.x==97&&o.pos.y==66&&o.size.x==64&&o.size.y==1344);
    bool logged=false;OnMemoryWarning([&](const std::string& text){logged=text=="Got memory warning";});C(logged);
}
