#pragma once
#include "gt403/native_batch7.hpp"
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
namespace gt403 {
void AddScalarInPlace(Vec2&,float) noexcept;
Vec2 Add(Vec2,Vec2) noexcept;
Vec2 Add(Vec2,float) noexcept;
void SubScalarInPlace(Vec2&,float) noexcept;
Vec2 Subtract(Vec2,Vec2) noexcept;
Vec2 Subtract(Vec2,float) noexcept;
Vec2 Multiply(Vec2,Vec2) noexcept;
void DivideInPlace(Vec2&,float) noexcept;
Vec2 Divide(Vec2,Vec2) noexcept;
Vec2 Divide(Vec2,float) noexcept;
void AddScalarInPlace(DoubleVec2&,double) noexcept;
DoubleVec2 Add(DoubleVec2,double) noexcept;
void SubScalarInPlace(DoubleVec2&,double) noexcept;

struct TileRuntimeFields {
    TileFlagState flag;
    std::uint32_t collision_type=0;
    std::uint8_t collision_12=0,x=0,y=0;
    std::uint16_t parent_6c=0,index_0c=0;
    std::uint32_t effect_4c=0,bg_effect_60=0,death_tick_38=0,disguise_84=0;
    Vec2 top_left{},bottom_right{};
};
using TickRead=std::function<std::uint32_t()>;
using ItemTypeRead=std::function<std::uint32_t(std::uint16_t)>;
void SetEffectTimer(TileRuntimeFields&,int,const TickRead&);
void SetBGEffectTimer(TileRuntimeFields&,int,const TickRead&);
void DeathByMe(TileRuntimeFields&,const std::function<bool(std::uint16_t)>&,const TickRead&);
bool IsMusicAmplifier(const TileRuntimeFields&,const std::function<int()>& protocol);
bool IsAutoDelete(const TileRuntimeFields&,const ItemTypeRead&);
bool IsCheckpoint(const TileRuntimeFields&,const ItemTypeRead&);
bool IsSwitcheroo(const TileRuntimeFields&,const ItemTypeRead&);
bool IsDeadly(const TileRuntimeFields&,const ItemTypeRead&);
bool IsCollidableServerCheck(const TileRuntimeFields&) noexcept;
bool IsCollidable(const TileRuntimeFields&) noexcept;
bool IsLockedOrWorldLocked(bool extra_present,std::uint8_t extra_type,std::uint16_t parent,bool world_lock) noexcept;
void SetTileParent(TileRuntimeFields&,std::uint16_t parent,std::uint16_t global_offset) noexcept;
void BuildCache(TileRuntimeFields&,int x,int y,int width) noexcept;
std::uint32_t GetItemID(const TileRuntimeFields&,const std::function<std::uint64_t()>& renderer,const std::function<bool(std::uint64_t)>& disguised);

struct MapRecordReader {
    virtual ~MapRecordReader()=default;
    virtual std::uint32_t effective_item(std::uint64_t tile)=0;
    virtual std::uint16_t foreground(std::uint64_t tile)=0;
    virtual std::uint16_t background(std::uint64_t tile)=0;
    virtual std::uint64_t item_table()=0;
    virtual std::uint32_t read32(std::uint64_t addr)=0;
    virtual std::uint16_t read16(std::uint64_t addr)=0;
    virtual bool is_solar(std::uint64_t tile)=0;
    virtual std::uint64_t extra(std::uint64_t tile)=0;
    virtual std::uint32_t growth(std::uint64_t extra)=0;
    virtual std::uint8_t extra_flags(std::uint64_t extra)=0;
};
std::uint64_t FindNextTileOfType(MapFields&,std::uint32_t type,std::uint32_t& index,MapRecordReader&);
std::uint64_t FindNextTileWithInfoFlag(MapFields&,std::uint16_t mask,std::uint32_t& index,MapRecordReader&);
std::uint64_t FindNextTileByBGID(MapFields&,std::uint32_t item,std::uint32_t& index,MapRecordReader&);
std::uint64_t FindNextFullSolar(MapFields&,std::uint8_t mask,std::uint32_t& index,MapRecordReader&);
bool IsThisAndFlipMatches(const MapFields&,int x,int y,int fg,bool flip,const std::function<std::uint32_t(std::uint64_t)>&,const FlagRead&);
bool IsThisBG(const MapFields&,int x,int y,int bg,int mode,const ReadItemId&,const FlagRead&);
struct IntRect {int left,top,right,bottom;};
using SetFG=std::function<void(std::uint64_t,std::uint16_t,std::uint16_t,std::uint64_t,bool)>;
using SetBG=std::function<void(std::uint64_t,std::uint16_t,std::uint16_t,std::uint64_t)>;
void FillRect(MapFields&,IntRect rect,int fg,int bg,const std::function<std::uint64_t()>& world,const SetFG&,const SetBG&);
void FillRectRandom(MapFields&,const IntRect&,int fg,int bg,std::uint32_t count,const std::function<int(int,int)>& random,const std::function<std::uint64_t()>& world,const SetFG&,const SetBG&);
void FillBorder(MapFields&,std::uint16_t fg,const std::function<std::uint64_t()>& world,const SetFG&);

struct ActiveItemFields {int active_288=0,selected_dc=0;std::uint64_t menu_2d8=0;};
void SetActiveItem(ActiveItemFields&,int item,bool global_flag,const std::function<void(int,int)>& quick_slot,const std::function<void(std::uint64_t,int)>& trade);
bool HaveBeenWaitingForReplyForMoreThan(std::uint32_t start,int interval,const TickRead&);
void OnFTUEWorldSwitchSetActive(bool&,VariantModel&);
void SetHasAccountSecured(bool&,VariantModel&);
void OnPaw2018SkinColor1Changed(bool&,VariantModel&);
void OnPaw2018SkinColor2Changed(bool&,VariantModel&);
void OnMagicCompassTrackingItemIDChanged(std::uint32_t&,VariantModel&);
void OnReceivedZodiacMode(std::uint32_t&,VariantModel&);
void OnSendIAPConfirmation(VariantModel&,const std::function<void(std::uint32_t)>& kill_order,const std::function<void()>& save);
void IncrementFunctionPacketCounter(std::map<std::string,std::uint32_t>&,const std::string&);
void SetupWeatherMascot(std::uint64_t mascot,const std::function<std::uint64_t(int,std::uint32_t&)>& find,const std::function<std::optional<std::uint32_t>()>& lock_extra_word,const std::function<void(std::uint64_t,std::uint64_t,int,int)>& setup);
}
