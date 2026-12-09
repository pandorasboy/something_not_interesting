#include "gt403/native_batch4.hpp"
#include <algorithm>
#include <cmath>
#include <limits>
namespace gt403 {
bool IsGravityJammer(const TileFields& t) noexcept {return t.foreground==4992;}
bool IsBalloonJammer(const TileFields& t) noexcept {return t.foreground==4884;}
bool IsBlockSpawner(std::uint16_t bg) noexcept {return bg==6864;}
std::uint16_t GetItemIDThatWillTakeDamage(std::uint16_t fg,std::uint16_t bg) noexcept {return fg?fg:bg;}
bool IsDoor(bool p,std::uint8_t t) noexcept {return p&&t==1;}
bool IsLock(bool p,std::uint8_t t) noexcept {return p&&t==3;}
bool IsHeartMonitor(bool p,std::uint8_t t) noexcept {return p&&t==11;}
bool IsRobot(bool p,std::uint8_t t) noexcept {return p&&t==63;}
bool IsBurglar(bool p,std::uint8_t t) noexcept {return p&&t==21;}
bool IsVendingMachine(bool p,std::uint8_t t) noexcept {return p&&t==24;}
bool IsMailbox(bool p,std::uint8_t t) noexcept {return p&&t==6;}
bool HasActualKeyToLock(std::int32_t owner,const TileExtraFields& e,std::int32_t user) noexcept {
    return owner==user||std::find(e.access_ids.begin(),e.access_ids.end(),user)!=e.access_ids.end();
}
bool RemovePersonAccessToLockID(TileExtraFields& e,std::int32_t id) {
    auto it=std::find(e.access_ids.begin(),e.access_ids.end(),id);
    if(it==e.access_ids.end()) return false;
    e.access_ids.erase(it);return true;
}
void RemovePersonAccessToLockIDByPos(TileExtraFields& e,int i) {
    // Valid index is a precondition, as in the original unchecked access.
    e.access_ids.erase(e.access_ids.begin()+i);
}
bool DressupCanBeUsed(const TileExtraFields& e,const std::function<std::uint32_t()>& tick) {
    const auto now=tick();return e.timer_28>now||e.timer_28<now-2000u;
}
namespace {
bool cycle(WeatherCycleFields& e,int count,std::uint32_t scale,const std::function<std::uint32_t()>& tick) {
    if(count<2) return false;
    const auto now=tick();
    if(now<e.last_34+e.interval_0c*scale) return false;
    e.last_34=now;return true;
}
std::int32_t signed_word(std::uint32_t w) noexcept {
    return w<=0x7fffffffu?static_cast<std::int32_t>(w):static_cast<std::int32_t>(static_cast<std::int64_t>(w)-0x100000000LL);
}
std::uint64_t address(const MapFields& m,std::uint32_t index) noexcept {
    return m.begin_18+static_cast<std::uint64_t>(index)*152u;
}
}
bool CheckWeatherCycle(WeatherCycleFields& e,int& count,const std::function<std::uint32_t()>& tick) {
    count=((e.flags_09>>2)&1)+((e.flags_09>>3)&1)+((e.flags_09>>4)&1);
    return cycle(e,count,1000,tick);
}
bool CheckWeatherCycleInfinity(WeatherCycleFields& e,int& count,const std::function<std::uint32_t()>& tick) {
    count=signed_word(static_cast<std::uint32_t>(e.ids.size()));return cycle(e,count,60000,tick);
}
int GetCurrentWeatherInfinity(const WeatherCycleFields& e,std::uint32_t index,const WeatherLookup& lookup) {
    if(index>=e.ids.size()) return 0;
    const auto item=lookup(e.ids[index]);return item.type==41?item.weather:0;
}
int ForceNextCycle(WeatherCycleFields& e,std::uint32_t index,const WeatherLookup& lookup,const std::function<std::uint32_t()>& tick) {
    if(e.ids.empty()) return 0;
    const auto item=lookup(e.ids[index%e.ids.size()]);
    if(item.type!=41) return 0;
    e.last_34=tick();return item.weather;
}
bool IsFlagged(const MapFields& m,int x,int y,int flag,const FlagRead& read) {
    const auto a=GetTileSafe(m,x,y);
    return a?(read(a)&static_cast<std::uint16_t>(flag))!=0:flag==0x400;
}
namespace {
std::uint64_t next_flag(const MapFields& m,std::uint32_t mask,std::uint32_t& index,const FlagRead& read,bool want) {
    // Valid vector bounds, size a multiple of 152. Native iteration uses unsigned W index.
    const auto count=(m.end_20-m.begin_18)/152;
    for(std::uint64_t i=index;i<count;++i) {
        const auto a=address(m,static_cast<std::uint32_t>(i));
        if(((read(a)&static_cast<std::uint16_t>(mask))!=0)==want) {
            index=static_cast<std::uint32_t>(i+1);return a;
        }
    }
    index=0;return 0;
}
}
std::uint64_t FindNextTileWithFlag(const MapFields& m,std::uint32_t mask,std::uint32_t& index,const FlagRead& read) {return next_flag(m,mask,index,read,true);}
std::uint64_t FindNextTileWithoutFlag(const MapFields& m,std::uint32_t mask,std::uint32_t& index,const FlagRead& read) {return next_flag(m,mask,index,read,false);}
std::uint64_t GetRandomTileWithFlag(MapFields& m,std::uint32_t mask,const std::function<int(int,int)>& random,const FlagRead& read) {
    // Original passes width/height directly to RandomRange; do not infer inclusive/exclusive contract.
    for(unsigned attempt=0;attempt<500;++attempt) {
        const auto x=random(0,m.width);const auto y=random(0,m.height);
        const auto i=signed_word(static_cast<std::uint32_t>(m.width)*static_cast<std::uint32_t>(y)+static_cast<std::uint32_t>(x));
        const auto a=m.begin_18+static_cast<std::uint64_t>(static_cast<std::int64_t>(i)*152);
        if(read(a)&static_cast<std::uint16_t>(mask)) return a;
    }
    return 0;
}
void FillRandom(int count,std::uint16_t id,const std::function<std::uint64_t()>& get_tile,const std::function<std::uint64_t()>& world,const std::function<void(std::uint64_t,std::uint16_t,std::uint16_t,std::uint64_t,bool)>& set) {
    for(int i=0;i<count;++i) {const auto tile=get_tile();set(tile,id,0,world(),false);}
}
bool MusicNoteIsOn(const SongState& s,int width,int x,int y) noexcept {
    if(s.first_column==-1) return false;
    const auto div=[width](int v){return width==0?0:width==-1&&v==std::numeric_limits<int>::min()?v:v/width;};
    const int prevrow=div(s.previous_column),currow=div(s.current_column);
    if(prevrow/14>y/14) return false;
    const auto rem=[width](int v,int q){return signed_word(static_cast<std::uint32_t>(v)-static_cast<std::uint32_t>(q)*static_cast<std::uint32_t>(width));};
    return currow/14>=y/14&&rem(s.previous_column,prevrow)<=x&&rem(s.current_column,currow)>=x;
}
void OnMapLoaded(RendererState& s,bool& flag,MapLoadBridge& b) {
    flag=false;b.clear_channels();const auto weather=b.active_weather(s.world_08);
    b.force_background(weather);b.fish_loaded();b.robots_loaded();s.song.interval=.15f;
    if(b.protocol()>=132&&b.anzu_platform()){b.reset_anzu_timer();b.update_anzu_rects();}
}
void TryDrawSpeicifedRegion(RegionState& s,const std::function<void()>& extractor,const std::function<void()>& counters,const std::function<void()>& shelves,const std::function<void(bool,unsigned,std::uint32_t,std::uint64_t)>& draw) {
    if(!s.loaded){extractor();counters();shelves();s.loaded=true;}
    if(s.nonempty[0]) draw(false,0,0x00ffffffu,0);
    if(s.nonempty[1]) draw(false,1,0xffffffffu,s.surface);
    if(s.nonempty[2]) draw(true,2,0xffffffffu,s.surface);
}
std::uint64_t GetWorldCamera(std::uint64_t r) noexcept {return r?r+0x98:0;}
void OnHideMenusRequest(const MenuDispatch& f){f(false,false,true,false);}
void OnHideInventoryRequest(const MenuDispatch& f){f(true,false,true,false);}
void OnHideChatRequest(const MenuDispatch& f){f(false,true,false,false);}
void OnActivateMenusRequest(const MenuDispatch& f){f(false,false,true,false);}
void OnShowInventoryRequest(const MenuDispatch& f){f(true,false,false,true);}
void OnShowChatRequest(const MenuDispatch& f){f(false,true,true,false);}
void OnDeactivatePVENPCManager(std::uint64_t p,bool active,const std::function<void(std::uint64_t)>& f){if(p&&active)f(p);}
namespace {
std::uint64_t track(std::uint64_t begin,std::uint64_t end,int index,unsigned stride,const TrackError& error) {
    if(index>=1){error((end-begin)/stride,index);return 0;}
    return begin+static_cast<std::uint64_t>(static_cast<std::int64_t>(index)*stride);
}
}
std::uint64_t GetMouseInputTrackInfo(std::uint64_t begin,std::uint64_t end,int index,const TrackError& e){return track(begin,end,index,16,e);}
std::uint64_t GetKeyboardInputTrackInfo(std::uint64_t begin,std::uint64_t end,int index,const TrackError& e){return track(begin,end,index,4,e);}
void SetManualRotationMode(bool& s,bool enabled,const std::function<void(bool)>& log){log(enabled);s=enabled;}
void OnEnterForeground(bool& pending,const std::function<void()>& audio,const std::function<void()>& signal,const std::function<void()>& query){audio();if(pending){pending=false;signal();}query();}
double Vec2RoundDouble(float v) noexcept {return static_cast<double>(v);}
std::int32_t Vec2RoundSigned32(float v) noexcept {
    const float rounded=std::floor(v+.5f);
    if(std::isnan(rounded))return 0;
    if(rounded>=2147483648.f)return std::numeric_limits<std::int32_t>::max();
    if(rounded<=-2147483648.f)return std::numeric_limits<std::int32_t>::min();
    return static_cast<std::int32_t>(rounded);
}
std::uint32_t Vec2RoundUnsigned32(float v) noexcept {
    const float rounded=std::floor(v+.5f);
    if(std::isnan(rounded)||rounded<=0)return 0;
    if(rounded>=4294967296.f)return std::numeric_limits<std::uint32_t>::max();
    return static_cast<std::uint32_t>(rounded);
}
std::uint64_t GetSoundObjectByFileName(const std::vector<SoundEntry>& entries,const std::string& name) noexcept {
    for(const auto& e:entries)if(e.filename==name)return e.object;
    return 0;
}
void StopMusic(AudioControlBridge& b){if(b.has_java_env())b.music_stop();}
void Stop(std::uint64_t music,std::uint64_t handle,AudioControlBridge& b,const std::function<void()>& stop_music){
    if(!handle)return;
    if(handle==music){stop_music();return;}
    if(b.has_java_env())b.sound_stop(static_cast<std::uint32_t>(handle));
}
bool IsPlaying(std::uint64_t music,std::uint64_t handle,AudioControlBridge& b){return handle!=0&&handle==music&&b.has_java_env()&&b.music_is_playing();}
void FadeOutMusic(std::uint32_t duration,AudioControlBridge& b){if(b.has_java_env())b.music_fadeout(duration);}
std::uint32_t GetPos(std::uint64_t music,std::uint64_t handle,AudioControlBridge& b){
    if(music!=handle){b.log_unsupported_position(false);return 0;}
    return b.has_java_env()?static_cast<std::uint32_t>(b.music_get_pos()):0;
}
void SetPos(std::uint64_t music,std::uint64_t handle,std::uint32_t pos,AudioControlBridge& b){
    if(music!=handle){b.log_unsupported_position(true);return;}
    if(b.has_java_env())b.music_set_pos(pos);
}
void Vibrate(bool suppressed,int duration,AudioControlBridge& b){if(!suppressed&&b.has_java_env())b.vibrate(static_cast<std::uint32_t>(duration));}
}
