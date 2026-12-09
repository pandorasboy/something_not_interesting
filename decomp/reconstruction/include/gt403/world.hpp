#pragma once
#include "gt403/renderer.hpp"
#include <cstdint>
#include <functional>
#include <vector>

namespace gt403 {
// Semantic field models based on exact observed ARM64 reads; no native layout claim.
struct TileFields {
    std::uint16_t foreground=0; // +4
    std::uint8_t x=0,y=0;       // +0xa,+0xb
    std::uint32_t field_14=0;
};
bool IsJammer(const TileFields&) noexcept;
bool IsPunchJammer(const TileFields&) noexcept;
bool IsZombieJammer(const TileFields&) noexcept;
bool IsConsumableJammer(const TileFields&) noexcept;
bool IsLightningCloud(const TileFields&) noexcept;
bool IsArchitectMachine(const TileFields&) noexcept;
bool IsDimensionBlock(const TileFields&) noexcept;
bool IsDropJammer(const TileFields&) noexcept;
bool IsAlwaysCollidable(const TileFields&) noexcept;

struct TileExtraFields {
    std::uint8_t type_08=0;
    std::uint32_t timer_28=0;
    std::int32_t growth_2c=0;
    std::vector<std::int32_t> access_ids; // vector +0x50
    std::int32_t food_78_0=0,water_78_4=0,sick_78_c=0;
};
using FinalizeGrowth = std::function<void(TileExtraFields&,std::uint32_t)>;
std::int32_t GetIDOfPersonWithAccessToLock(const TileExtraFields&,int);
void ChangeLockAccessID(TileExtraFields&,int,std::int32_t);
void ZeroPersonAccessID(TileExtraFields&,int);
int GetNegativeIDOfAccess(const TileExtraFields&);
std::int32_t GetGrowth(TileExtraFields&,const FinalizeGrowth&);
void SetGrowth(TileExtraFields&,std::int32_t,const FinalizeGrowth&);
std::int32_t GetTamagotchiFood(TileExtraFields&,const FinalizeGrowth&);
std::int32_t GetTamagotchiWater(TileExtraFields&,const FinalizeGrowth&);
void SetTimerToNow(TileExtraFields&,const std::function<std::uint32_t()>&);
bool NeedToStoreCharFlags(std::int32_t item,std::uint16_t world_field_0a) noexcept;

struct MapFields {
    std::int32_t width=0,height=0;
    std::uint64_t begin_18=0,end_20=0;
};
struct IntVec2 {std::int32_t x,y;};
std::uint64_t GetTileSafe(const MapFields&,std::int32_t x,std::int32_t y) noexcept;
std::uint64_t GetTileByMapIndexSafe(const MapFields&,std::int32_t i) noexcept;
std::uint64_t GetMiddleTile(const MapFields&) noexcept;
std::uint64_t GetRandomTileOnRow(MapFields&,std::int32_t row,const std::function<std::int32_t(std::int32_t)>&);
int CalcDistanceAStar(const TileFields& from,const TileFields& to) noexcept;
bool CanTreeGrowHere(const MapFields&,const TileFields&,const std::function<bool(std::uint64_t)>&);
void ChooseVisual(const MapFields&,int x,int y,const std::function<void(std::uint64_t)>&);
void CalculateXYByArea(const MapFields&,int visual,IntVec2& start,IntVec2& end) noexcept;

// All selected vector index operators use an unchecked unsigned index.
template<unsigned Bytes>
constexpr std::uint64_t Vec2ElementAddress(std::uint64_t base,std::uint32_t index) noexcept {
    static_assert(Bytes==1||Bytes==2||Bytes==4||Bytes==8,"only reviewed element widths");
    return base+static_cast<std::uint64_t>(index)*Bytes;
}

struct WorldFlags {
    std::uint16_t field_e0=0;
    bool lock_present=false, extra_present=false;
    std::uint8_t extra_flags_09=0;
};
bool AnzuWeatherActive(const WorldFlags&) noexcept;
// Native UserMusicIsEnabled dereferences the extra pointer when lock exists;
// caller must supply valid extra data in that case.
bool UserMusicIsEnabled(const WorldFlags&) noexcept;
bool MusicBlockRenderingIsEnabled(const WorldFlags&) noexcept;
void CheckGuildBackground(std::uint32_t field_f0,const std::function<void(int)>&);
void RenderMusicBlockOverlay(const WorldFlags&,int current_column,std::uint32_t field_2af0,const std::function<void(int)>&);
bool IsDisguised(std::uint64_t tile,const std::vector<std::uint64_t>& linked_tiles) noexcept;
struct HumanMusicSource {
    float x=0,y=0;
    int id=0;
    std::uint32_t until_tick=0;
};
void AddHumanMusicSource(HumanMusicSource&,float,float,int,const std::function<std::uint32_t()>&);
void InitWeather(const std::function<void()>& set_channels_false,const std::function<int()>& active_weather,const std::function<void(int)>& force_background);
void UpdateShowRegionInfo(bool& flag_4190,const std::function<void()>& extractor,const std::function<void()>& counters,const std::function<void()>& shelves);

struct BaseAppFields {
    std::uint32_t tick_1cc=0,tick_1d4=0;
    std::uint64_t touches_998=0;
};
std::uint32_t GetTickTimingSystem(const BaseAppFields&,int system) noexcept;
std::uint64_t GetTouch(const BaseAppFields&,std::int32_t index) noexcept;
bool IsTradeMenuActive(std::uint64_t trade_2d8) noexcept;
std::int32_t GetQuickToolInSlot(const std::vector<std::int16_t>&,int index);
void OnForceTradeEnd(std::uint64_t trade_2d8,const std::function<void(std::uint64_t)>&);
void OnClearNPCMessage(std::uint64_t self,const std::function<void(std::uint64_t)>&);
void OnClearAllTutorialArrows(std::uint64_t self,const std::function<void(std::uint64_t)>&);
void OnResetInventoryPosRequest(const std::function<void()>&);
void OnFailedToEnterWorld(const std::function<void()>&);
void OnDisableIAPScreen(const std::function<void()>&);
void OnProgressUIPlayAnim(const std::function<void()>&);
void SetBGWithWorldPointer(std::uint16_t fg,std::uint16_t bg,std::uint64_t world,
    const std::function<void(std::uint16_t,std::uint16_t,std::uint64_t)>&);
void SetWithWorldPointer(std::uint16_t fg,std::uint16_t bg,std::uint64_t world,bool flag,
    const std::function<void(std::uint16_t,std::uint16_t,std::uint64_t,bool)>&);
bool VariantNotEqual(const std::function<std::uint32_t()>& equal_raw);
}
