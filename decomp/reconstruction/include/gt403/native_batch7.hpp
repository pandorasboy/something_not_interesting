#pragma once
#include "gt403/native_batch5.hpp"
#include "gt403/native_batch6.hpp"
#include <array>
#include <map>
#include <memory>
#include <string>
namespace gt403 {
// Native W-register arithmetic is modular, even for signed vector lanes.
UIntVec2 Multiply(UIntVec2,std::uint32_t) noexcept;
UIntVec2 Divide(UIntVec2,std::uint32_t) noexcept;
void AddScalarInPlace(IntVec2&,int) noexcept;
IntVec2 Add(IntVec2,IntVec2) noexcept;
IntVec2 Add(IntVec2,int) noexcept;
void SubScalarInPlace(IntVec2&,int) noexcept;
IntVec2 Subtract(IntVec2,IntVec2) noexcept;
IntVec2 Subtract(IntVec2,int) noexcept;
void MulScalarInPlace(IntVec2&,int) noexcept;
IntVec2 Multiply(IntVec2,IntVec2) noexcept;
IntVec2 Multiply(IntVec2,int) noexcept;
float Dot(Vec2,Vec2) noexcept;

struct TileFlagState {
    std::uint16_t foreground=0, flags=0, field_5a=0;
};
bool IsDeathTrapWall(const TileFields&) noexcept;
bool IsSucker(bool extra_present,std::uint8_t type) noexcept;
Vec2 GetPosInWorldCoordinates(const TileFields&) noexcept;
Vec2 GetCenterInWorldCoordinates(const TileFields&) noexcept;
void SetFlag(TileFlagState&,std::uint16_t mask,std::uint16_t global_offset) noexcept;
void RemoveFlag(TileFlagState&,std::uint16_t mask,std::uint16_t global_offset) noexcept;
void ToggleFlag(TileFlagState&,std::uint16_t mask,std::uint16_t global_offset) noexcept;
bool ShadowFailed(const TileFlagState&,std::uint16_t global_offset) noexcept;
std::uint16_t GetTileParentIncludingWorldLocks(std::uint16_t parent,bool lock_present,std::uint16_t lock_index) noexcept;
std::uint64_t GetTileParentPointerIncludingWorldLocks(const MapFields&,std::uint16_t parent,bool lock_present,std::uint16_t lock_index) noexcept;
void CopyTileLock(std::uint16_t& dst_flags,std::uint16_t src_flags,LockCopyFields* dst_extra,const LockCopyFields& src_extra);
bool IsEditable(const TileFields&,const std::function<std::uint64_t()>& item_table,const std::function<bool(std::uint64_t)>&);

using ReadItemId=std::function<std::uint16_t(std::uint64_t)>;
using IsFossilRock=std::function<bool(int,bool)>;
std::uint64_t FindNextTileByItemID(MapFields&,int item,std::uint32_t& index,const ReadItemId&);
std::uint64_t FindNextTileThatCanFossilize(MapFields&,std::uint32_t& index,bool,const ReadItemId&,const IsFossilRock&);
void RemoveTooManyFossils(MapFields&,const ReadItemId&,const IsFossilRock&,const std::function<int(int)>& regular,const std::function<void(std::uint64_t,std::uint16_t)>& set);
unsigned GetLockCountWithThisOwner(MapFields&,int owner,const std::function<bool(std::uint64_t)>& is_lock,const std::function<const LockCopyFields*(std::uint64_t)>& extra);
void RebuildIndexes(MapFields&,const std::function<void(std::uint64_t,int,int,MapFields&)>& build,const std::function<void(std::uint64_t)>& choose);
void FillMap(MapFields&,int fg,int bg,const std::function<std::uint64_t()>& world,const std::function<void(std::uint64_t,std::uint16_t,std::uint16_t,std::uint64_t,bool)>& set,const std::function<void(std::uint64_t,std::uint16_t,std::uint16_t,std::uint64_t)>& set_bg);
void ClearTileMap(MapFields&,const std::function<void(std::uint64_t)>& clear,const std::function<std::uint64_t(std::uint64_t)>& extra90,const std::function<void(std::uint64_t)>& destroy,const std::function<void(std::uint64_t)>& zero_extra);
bool IsThisBGAndFlipMatches(const MapFields&,int x,int y,int bg,bool flip,const ReadItemId& read_bg,const FlagRead&);
bool IsThisSteampunk(const MapFields&,int x,int y,const ReadItemId&,const FlagRead&,const std::function<bool(std::uint64_t)>& accepts,const std::function<std::uint32_t(std::uint64_t)>& field14);

// Variant value model: offset-indexed raw word storage avoids aliasing and
// retains all unrelated words when the native routine touches only one lane.
struct VariantModel {
    std::uint32_t type=0;
    std::uint64_t pointer_08=0;
    std::array<std::uint32_t,4> words{};
    std::string text;
    using Signal=std::function<void(VariantModel&)>;
    std::shared_ptr<Signal> changed;
    VariantModel()=default;
    VariantModel(const VariantModel&);
    VariantModel& operator=(const VariantModel&)=delete;
    void Set(const VariantModel&);
    VariantModel& operator+=(const VariantModel&);
    Signal* GetSigOnChanged();
    explicit VariantModel(const std::string&);
    explicit VariantModel(std::string&&);
    void Set(const std::string&);
    void Set(std::string&&);
    void ClearConnections();
    bool operator==(const VariantModel&) const;
    VariantModel& operator-=(const VariantModel&);
    float Float(unsigned lane) const noexcept;
    void StoreFloat(unsigned lane,float) noexcept;
};

// Models the two separately allocated extra records referenced by +0x78/+0x80.
// Offset names are intentional; semantic names and ABI sizes remain provisional.
struct IncubationFields {
    std::uint32_t field_04=0,field_14=0,field_1c=0,field_20=0;
    std::uint8_t flag_11=0,flag_24=0;
};
struct GrowthFields {
    TileExtraFields tile;
    std::uint8_t flags_09=0,flag_30=0;
    std::uint32_t field_0c=0,field_34=0;
    bool pet_present=false;
    IncubationFields* incubation=nullptr;
};
void FinalizeTileGrowth(GrowthFields&,std::uint32_t milliseconds,const std::function<std::uint32_t()>& tick);

struct AppShutdownState {std::uint8_t flag_1ba=0,flag_a00=0;};
void KillBaseApp(AppShutdownState&,const std::function<void()>& virtual_delete);
void AddCommandLineParm(std::vector<std::string>&,const std::string&);
std::string GetAppVersion(const std::string&);
bool IsInFTUE(bool field_36c,bool player_present,std::uint8_t player_flags) noexcept;
bool ShouldHideWorldQuit(bool field_36c,bool player_present,std::uint8_t player_flags) noexcept;
struct PurchaseState {bool field_cd8=false;std::uint64_t manager=0;};
void OnRestorePurchases(const std::function<PurchaseState&()>& get_app,const std::function<void(std::uint64_t)>& sync);
void OnPacketRequiringReplySent(std::uint32_t& tick_2c4,const std::function<std::uint32_t()>&);
void OnGotPacketReply(std::uint32_t& tick_2c4,bool& field_2d4,std::uint64_t world,const std::function<void()>& send_pending);
struct ServerTimeState {int seconds=0;bool valid=false;std::uint32_t tick=0;};
void TimeSetSecondsFromServer(ServerTimeState&,int,const std::function<std::uint32_t(int)>&);
void KillTradeMenu(std::uint64_t& menu,const std::function<void(std::uint64_t)>& hide,const std::function<void(std::uint64_t)>& destroy);
void ClearTabStatics(std::map<std::string,int>&);
void OnHideMissionTimer(bool variant_present,const std::function<std::uint64_t()>& root,const std::function<void(std::uint64_t,bool)>& set);
void InitAndroidAudioState(NativeAudioPlaybackState&,const std::function<void()>& base_constructor);
bool DeleteSoundObjectByFileName(NativeAudioPlaybackState&,const std::string&);
}
