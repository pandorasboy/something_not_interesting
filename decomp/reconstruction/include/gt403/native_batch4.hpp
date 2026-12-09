#pragma once
#include "gt403/world.hpp"
#include <string>
#include <array>
namespace gt403 {
bool IsGravityJammer(const TileFields&) noexcept;
bool IsBalloonJammer(const TileFields&) noexcept;
bool IsBlockSpawner(std::uint16_t background) noexcept;
std::uint16_t GetItemIDThatWillTakeDamage(std::uint16_t fg,std::uint16_t bg) noexcept;
bool IsDoor(bool present,std::uint8_t type) noexcept;
bool IsLock(bool present,std::uint8_t type) noexcept;
bool IsHeartMonitor(bool present,std::uint8_t type) noexcept;
bool IsRobot(bool present,std::uint8_t type) noexcept;
bool IsBurglar(bool present,std::uint8_t type) noexcept;
bool IsVendingMachine(bool present,std::uint8_t type) noexcept;
bool IsMailbox(bool present,std::uint8_t type) noexcept;
bool HasActualKeyToLock(std::int32_t owner,const TileExtraFields&,std::int32_t user) noexcept;
bool RemovePersonAccessToLockID(TileExtraFields&,std::int32_t);
void RemovePersonAccessToLockIDByPos(TileExtraFields&,int);
bool DressupCanBeUsed(const TileExtraFields&,const std::function<std::uint32_t()>& tick);
struct WeatherCycleFields {
    std::uint8_t flags_09=0;
    std::uint32_t interval_0c=0,last_34=0;
    std::vector<std::int32_t> ids;
};
struct WeatherItem {int type,weather;};
using WeatherLookup=std::function<WeatherItem(std::int32_t)>;
bool CheckWeatherCycle(WeatherCycleFields&,int& count,const std::function<std::uint32_t()>& tick);
bool CheckWeatherCycleInfinity(WeatherCycleFields&,int& count,const std::function<std::uint32_t()>& tick);
int GetCurrentWeatherInfinity(const WeatherCycleFields&,std::uint32_t index,const WeatherLookup&);
int ForceNextCycle(WeatherCycleFields&,std::uint32_t index,const WeatherLookup&,const std::function<std::uint32_t()>& tick);
using FlagRead=std::function<std::uint16_t(std::uint64_t)>;
bool IsFlagged(const MapFields&,int x,int y,int flag,const FlagRead&);
std::uint64_t FindNextTileWithFlag(const MapFields&,std::uint32_t mask,std::uint32_t& index,const FlagRead&);
std::uint64_t FindNextTileWithoutFlag(const MapFields&,std::uint32_t mask,std::uint32_t& index,const FlagRead&);
std::uint64_t GetRandomTileWithFlag(MapFields&,std::uint32_t mask,const std::function<int(int,int)>& random,const FlagRead&);
void FillRandom(int count,std::uint16_t id,const std::function<std::uint64_t()>& get_tile,const std::function<std::uint64_t()>& world,const std::function<void(std::uint64_t,std::uint16_t,std::uint16_t,std::uint64_t,bool)>& set);
bool MusicNoteIsOn(const SongState&,int width,int x,int y) noexcept;
struct MapLoadBridge {
    virtual ~MapLoadBridge()=default;
    virtual void clear_channels()=0;
    virtual int active_weather(std::uint64_t world)=0;
    virtual void force_background(int)=0;
    virtual void fish_loaded()=0;
    virtual void robots_loaded()=0;
    virtual int protocol()=0;
    virtual bool anzu_platform()=0;
    virtual void reset_anzu_timer()=0;
    virtual void update_anzu_rects()=0;
};
void OnMapLoaded(RendererState&,bool& flag_f4,MapLoadBridge&);
struct RegionState {
    bool loaded=false;
    std::array<bool,3> nonempty{};
    std::uint64_t surface=0;
};
void TryDrawSpeicifedRegion(RegionState&,const std::function<void()>& extractor,const std::function<void()>& counters,const std::function<void()>& shelves,const std::function<void(bool vertical,unsigned index,std::uint32_t color,std::uint64_t surface)>& draw);
std::uint64_t GetWorldCamera(std::uint64_t renderer) noexcept;
using MenuDispatch=std::function<void(bool,bool,bool,bool)>;
void OnHideMenusRequest(const MenuDispatch&);
void OnHideInventoryRequest(const MenuDispatch&);
void OnHideChatRequest(const MenuDispatch&);
void OnActivateMenusRequest(const MenuDispatch&);
void OnShowInventoryRequest(const MenuDispatch&);
void OnShowChatRequest(const MenuDispatch&);
void OnDeactivatePVENPCManager(std::uint64_t manager,bool active,const std::function<void(std::uint64_t)>&);
using TrackError=std::function<void(std::uint64_t count,int index)>;
std::uint64_t GetMouseInputTrackInfo(std::uint64_t begin,std::uint64_t end,int index,const TrackError&);
std::uint64_t GetKeyboardInputTrackInfo(std::uint64_t begin,std::uint64_t end,int index,const TrackError&);
void SetManualRotationMode(bool& state,bool enabled,const std::function<void(bool)>& log);
void OnEnterForeground(bool& pending,const std::function<void()>& audio,const std::function<void()>& signal,const std::function<void()>& query);
double Vec2RoundDouble(float) noexcept;
std::int32_t Vec2RoundSigned32(float) noexcept;
std::uint32_t Vec2RoundUnsigned32(float) noexcept;
// Narrow instantiation bodies perform the same signed conversion to W0;
// caller-side interpretation of the narrow result is not asserted here.
struct SoundEntry {std::string filename;std::uint64_t object;};
std::uint64_t GetSoundObjectByFileName(const std::vector<SoundEntry>&,const std::string&) noexcept;
struct AudioControlBridge {
    virtual ~AudioControlBridge()=default;
    virtual bool has_java_env()=0;
    virtual void music_stop()=0;
    virtual void sound_stop(std::uint32_t)=0;
    virtual bool music_is_playing()=0;
    virtual void music_fadeout(std::uint32_t)=0;
    virtual std::int32_t music_get_pos()=0;
    virtual void music_set_pos(std::uint32_t)=0;
    virtual void vibrate(std::uint32_t)=0;
    virtual void log_unsupported_position(bool setting)=0;
};
void StopMusic(AudioControlBridge&);
void Stop(std::uint64_t music_channel,std::uint64_t handle,AudioControlBridge&,const std::function<void()>& virtual_stop_music);
bool IsPlaying(std::uint64_t music_channel,std::uint64_t handle,AudioControlBridge&);
void FadeOutMusic(std::uint32_t duration,AudioControlBridge&);
std::uint32_t GetPos(std::uint64_t music_channel,std::uint64_t handle,AudioControlBridge&);
void SetPos(std::uint64_t music_channel,std::uint64_t handle,std::uint32_t pos,AudioControlBridge&);
void Vibrate(bool suppressed,int duration,AudioControlBridge&);
}
