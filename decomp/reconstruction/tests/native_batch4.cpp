#include "gt403/native_batch4.hpp"
#include <iostream>
#include <cstdlib>
#include <limits>
using namespace gt403;
#define C(e) do{if(!(e)){std::cerr<<__LINE__<<": " #e <<'\n';std::exit(1);}}while(false)
struct Load:MapLoadBridge{
    std::string calls;int p=132;bool anzu=true;
    void clear_channels()override{calls+="c";}
    int active_weather(std::uint64_t w)override{C(w==4);calls+="w";return 7;}
    void force_background(int n)override{C(n==7);calls+="b";}
    void fish_loaded()override{calls+="f";}
    void robots_loaded()override{calls+="r";}
    int protocol()override{calls+="p";return p;}
    bool anzu_platform()override{calls+="a";return anzu;}
    void reset_anzu_timer()override{calls+="t";}
    void update_anzu_rects()override{calls+="u";}
};
struct Audio:AudioControlBridge{
    std::string calls;bool env=true;
    bool has_java_env()override{calls+="e";return env;}
    void music_stop()override{calls+="m";}
    void sound_stop(std::uint32_t h)override{C(h==5);calls+="s";}
    bool music_is_playing()override{calls+="i";return true;}
    void music_fadeout(std::uint32_t n)override{C(n==19);calls+="f";}
    std::int32_t music_get_pos()override{calls+="g";return -1;}
    void music_set_pos(std::uint32_t n)override{C(n==22);calls+="p";}
    void vibrate(std::uint32_t n)override{C(n==0xffffffffu);calls+="v";}
    void log_unsupported_position(bool set)override{calls+=set?"S":"G";}
};
int main(){
    TileFields t;t.foreground=4992;C(IsGravityJammer(t));t.foreground=4884;C(IsBalloonJammer(t));C(IsBlockSpawner(6864)&&!IsBlockSpawner(0));
    C(GetItemIDThatWillTakeDamage(5,6)==5&&GetItemIDThatWillTakeDamage(0,6)==6);
    C(IsDoor(true,1)&&IsLock(true,3)&&IsHeartMonitor(true,11)&&IsRobot(true,63)&&IsBurglar(true,21)&&IsVendingMachine(true,24)&&IsMailbox(true,6));
    C(!IsDoor(false,1)&&!IsLock(true,1)&&!IsMailbox(false,6));
    TileExtraFields e;e.access_ids={2,3,2};C(HasActualKeyToLock(8,e,8)&&HasActualKeyToLock(8,e,3)&&!HasActualKeyToLock(8,e,4));
    C(RemovePersonAccessToLockID(e,2));C((e.access_ids==std::vector<std::int32_t>{3,2}));C(!RemovePersonAccessToLockID(e,9));
    RemovePersonAccessToLockIDByPos(e,1);C(e.access_ids.size()==1);
    e.timer_28=1000;C(!DressupCanBeUsed(e,[]{return 3000u;}));C(DressupCanBeUsed(e,[]{return 3001u;}));C(DressupCanBeUsed(e,[]{return 999u;}));
    WeatherCycleFields w;int count=-1, ticks=0;std::uint32_t now=1100;
    auto tick=[&]{++ticks;return now;};w.flags_09=4;w.interval_0c=1;w.last_34=100;
    C(!CheckWeatherCycle(w,count,tick)&&count==1&&ticks==0);
    w.flags_09=12;now=1099;C(!CheckWeatherCycle(w,count,tick)&&count==2);now=1100;C(CheckWeatherCycle(w,count,tick)&&w.last_34==1100);
    w.ids={12,13,14};w.last_34=0;now=60000;C(CheckWeatherCycleInfinity(w,count,tick)&&count==3);
    auto lookup=[](int id){return WeatherItem{id==13?41:0,17};};
    C(GetCurrentWeatherInfinity(w,1,lookup)==17&&GetCurrentWeatherInfinity(w,3,lookup)==0&&GetCurrentWeatherInfinity(w,0,lookup)==0);
    now=80000;C(ForceNextCycle(w,4,lookup,tick)==17&&w.last_34==80000);C(ForceNextCycle(w,0,lookup,tick)==0);
    MapFields m{3,2,1000,1000+6*152};std::array<std::uint16_t,6> flags{0,2,0,4,2,0};
    auto read=[&](std::uint64_t a){return flags.at((a-1000)/152);};
    C(IsFlagged(m,1,0,2,read)&&!IsFlagged(m,0,0,2,read));C(IsFlagged(m,-1,0,0x400,read)&&!IsFlagged(m,-1,0,0x401,read));
    std::uint32_t i=0;C(FindNextTileWithFlag(m,2,i,read)==1152&&i==2);C(FindNextTileWithFlag(m,2,i,read)==1608&&i==5);C(FindNextTileWithFlag(m,2,i,read)==0&&i==0);
    C(FindNextTileWithoutFlag(m,2,i,read)==1000&&i==1);C(FindNextTileWithoutFlag(m,2,i,read)==1304&&i==3);
    int n=0;C(GetRandomTileWithFlag(m,2,[&](int a,int b){C(a==0);++n;return b==3?1:0;},read)==1152&&n==2);
    n=0;C(GetRandomTileWithFlag(m,8,[&](int,int){++n;return 0;},read)==0&&n==1000);
    n=0;FillRandom(3,55,[&]{++n;return 10u;},[]{return 11u;},[](auto a,auto b,auto c,auto d,auto f){C(a==10&&b==55&&c==0&&d==11&&!f);});C(n==3);
    SongState s{};s.first_column=0;s.previous_column=2;s.current_column=4;C(MusicNoteIsOn(s,10,3,0));C(!MusicNoteIsOn(s,10,5,0)&&!MusicNoteIsOn(s,10,3,14));s.first_column=-1;C(!MusicNoteIsOn(s,10,3,0));
    RendererState r;r.world_08=4;bool flag=true;Load l;OnMapLoaded(r,flag,l);C(!flag&&r.song.interval==.15f&&l.calls=="cwbfrpatu");
    l.calls.clear();l.p=131;OnMapLoaded(r,flag,l);C(l.calls=="cwbfrp");
    RegionState region;region.nonempty={true,true,true};region.surface=19;std::string seq;
    auto draw=[&](bool v,unsigned j,std::uint32_t col,std::uint64_t sur){C(v==(j==2));C(col==(j==0?0xffffffu:0xffffffffu));C(sur==(j==0?0u:19u));seq+=char('0'+j);};
    TryDrawSpeicifedRegion(region,[&]{seq+="e";},[&]{seq+="c";},[&]{seq+="s";},draw);C(seq=="ecs012"&&region.loaded);
    seq.clear();TryDrawSpeicifedRegion(region,[]{C(false);},[]{C(false);},[]{C(false);},draw);C(seq=="012");
    C(GetWorldCamera(0)==0&&GetWorldCamera(100)==252);
    unsigned bits=0;auto menu=[&](bool a,bool b,bool c,bool d){bits=a+2*b+4*c+8*d;};
    OnHideMenusRequest(menu);C(bits==4);OnHideInventoryRequest(menu);C(bits==5);OnHideChatRequest(menu);C(bits==2);OnActivateMenusRequest(menu);C(bits==4);OnShowInventoryRequest(menu);C(bits==9);OnShowChatRequest(menu);C(bits==6);
    OnDeactivatePVENPCManager(0,true,[](auto){C(false);});OnDeactivatePVENPCManager(9,false,[](auto){C(false);});OnDeactivatePVENPCManager(9,true,[](auto p){C(p==9);});
    auto err=[](std::uint64_t count,int i){C(count==4&&i==1);};
    C(GetMouseInputTrackInfo(1000,1064,0,err)==1000&&GetMouseInputTrackInfo(1000,1064,-1,err)==984&&GetMouseInputTrackInfo(1000,1064,1,err)==0);
    C(GetKeyboardInputTrackInfo(1000,1016,-1,err)==996&&GetKeyboardInputTrackInfo(1000,1016,1,err)==0);
    flag=false;SetManualRotationMode(flag,true,[&](bool v){C(v&&!flag);});C(flag);
    seq.clear();OnEnterForeground(flag,[&]{seq+="a";},[&]{C(!flag);seq+="s";},[&]{seq+="q";});C(seq=="asq"&&!flag);
    C(Vec2RoundDouble(.25f)==.25&&Vec2RoundSigned32(-1.5f)==-1&&Vec2RoundSigned32(1.5f)==2&&Vec2RoundUnsigned32(-1)==0);
    C(Vec2RoundSigned32(std::numeric_limits<float>::infinity())==std::numeric_limits<std::int32_t>::max());
    C(Vec2RoundUnsigned32(std::numeric_limits<float>::quiet_NaN())==0);
    C(GetSoundObjectByFileName({{"abc",1},{"abc",2}},"abc")==1&&GetSoundObjectByFileName({{"abc",1}},"ab")==0);
    Audio b;StopMusic(b);C(b.calls=="em");b.calls.clear();
    Stop(7,0,b,[]{C(false);});C(b.calls.empty());Stop(7,7,b,[&]{b.calls+="M";});C(b.calls=="M");
    Stop(7,0x100000005ULL,b,[]{C(false);});C(b.calls=="Mes");
    b.calls.clear();C(!IsPlaying(7,5,b)&&b.calls.empty());C(IsPlaying(7,7,b)&&b.calls=="ei");
    b.calls.clear();FadeOutMusic(19,b);C(GetPos(7,7,b)==0xffffffffu);SetPos(7,7,22,b);Vibrate(false,-1,b);C(b.calls=="efegepev");
    b.calls.clear();C(GetPos(7,0,b)==0);SetPos(7,0,1,b);Vibrate(true,0,b);C(b.calls=="GS");
    b.calls.clear();b.env=false;StopMusic(b);C(!IsPlaying(7,7,b)&&b.calls=="ee");
    std::cout<<"Native batch 4 fixtures passed\n";
}
