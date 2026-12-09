#pragma once
#include "gt403/native_batch4.hpp"
namespace gt403 {
bool IsDonationBox(bool,std::uint8_t) noexcept;
bool IsMannequin(bool,std::uint8_t) noexcept;
bool IsDressup(bool,std::uint8_t) noexcept;
bool IsToyBox(bool,std::uint8_t) noexcept;
bool IsBulletin(bool,std::uint8_t) noexcept;
bool IsAchievementBlock(bool,std::uint8_t) noexcept;
bool IsTree(bool,std::uint8_t) noexcept;
bool IsSolar(bool,std::uint8_t) noexcept;
bool IsCrystal(bool,std::uint8_t) noexcept;
bool IsProvider(bool,std::uint8_t) noexcept;
int GetTamagotchiSick(TileExtraFields&,const FinalizeGrowth&);
void ModGrowth(TileExtraFields&,int delta,int maximum,const FinalizeGrowth&);
void GivePersonAccessToLockID(TileExtraFields&,int id);
int GetTruePeopleWithAccessToLockCount(const TileExtraFields&) noexcept;
struct LockCopyFields {
    std::uint8_t flags_09=0;
    std::uint32_t owner_0c=0;
    TileExtraFields extra;
    std::uint64_t field_b0=0;
};
void CopyLock(LockCopyFields&,const LockCopyFields&); // distinct source/destination
int GetCurrentWeather(std::uint8_t flags,std::uint32_t index) noexcept;
void SetItemID(std::uint16_t& fg,std::uint16_t flag,std::uint16_t& field_5a,std::uint16_t offset,std::uint16_t id) noexcept;
int FindShortestOpenTileAStar(const TileFields& target,const std::vector<TileFields>& open) noexcept;
void PickVisualsAroundTile(MapFields&,int x,int y,const std::function<void(std::uint64_t)>&);
void ChooseVisualsForEntireMap(MapFields&,const std::function<void(std::uint64_t)>&);
Vec2 GetRandomEmptySpotWorld(MapFields&,const std::function<int(int,int)>& random,const std::function<bool(std::uint64_t)>& collidable);
void RemoveAllTilesFromThisLock(MapFields&,const std::function<std::uint16_t()>& lock_index,const std::function<std::uint16_t(std::uint64_t)>& parent,const std::function<void(std::uint64_t)>& clear_parent);
int ScanTilesMem(bool mode,const std::function<void(int& bytes,bool,bool,std::uint16_t,int,bool&)>& serialize);
struct UIntVec2 {std::uint32_t x,y;};
struct DoubleVec2 {double x,y;};
IntVec2 Negate(IntVec2) noexcept;
Vec2 Negate(Vec2) noexcept;
void ScaleInPlace(Vec2&,float) noexcept;
Vec2 Scale(Vec2,float) noexcept;
void ScaleInPlace(DoubleVec2&,double) noexcept;
void AddScalarInPlace(UIntVec2&,std::uint32_t) noexcept;
UIntVec2 AddScalar(UIntVec2,std::uint32_t) noexcept;
void SubScalarInPlace(UIntVec2&,std::uint32_t) noexcept;
UIntVec2 SubScalar(UIntVec2,std::uint32_t) noexcept;
void MulScalarInPlace(UIntVec2&,std::uint32_t) noexcept;
float GetMaxZoomForThisScreenSize(const std::function<float()>&);
bool HasGrowpedia(bool inventory_present,std::uint8_t field_13d) noexcept;
void SetTradeItemSelected(int& current,std::uint64_t menu,int id,const std::function<void(std::uint64_t,int)>&);
bool WasMouseInputHandled(std::uint64_t begin,std::uint64_t end,int index,const TrackError&,const std::function<bool(std::uint64_t)>&);
unsigned GetTotalActiveTouches(const std::array<std::uint8_t,12>&) noexcept;
void ResetTouches(const std::function<bool(unsigned)>& active,const std::function<void(unsigned)>& log,const std::function<Vec2(unsigned)>& pos,const std::function<void(int,Vec2,int,int,int)>& send);
void OnEnterBackground(bool& pending,const std::function<int()>& platform,const std::function<void()>& signal_a0,const std::function<void()>& signal_b8,const std::function<void()>& audio,const std::function<void()>& query);
void UpdateBaseApp(const std::function<void()>& timer,const std::function<std::uint64_t()>& message,const std::function<void(std::uint64_t)>& update_message,const std::function<std::uint64_t()>& audio,const std::function<void(std::uint64_t)>& update_audio,const std::function<void()>& signal);
std::vector<std::string> GetCommandLineParms(const std::vector<std::string>&);
void OnRemoveGameLogic(const std::function<void()>& base_on_remove);
void SetVariant(const std::function<void()>& set);
void OnAchievementCompleted(std::uint32_t& type,std::uint32_t& value,bool has_signal,const std::function<void()>& notify);
void CountObelisks(std::uint32_t& count,int width,int height,const std::function<std::uint64_t()>& tile_base,const std::function<std::uint16_t(std::uint64_t)>& item_id,const std::function<std::uint32_t(std::uint64_t)>& deadline,const std::function<std::uint32_t()>& tick);
}
