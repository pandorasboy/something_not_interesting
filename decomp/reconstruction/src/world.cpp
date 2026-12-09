#include "gt403/world.hpp"
#include <algorithm>
#include <cstdlib>

namespace gt403 {
namespace {
std::int32_t signed32(std::uint32_t x) noexcept {
    return x<=0x7fffffffu?static_cast<std::int32_t>(x):
        static_cast<std::int32_t>(static_cast<std::int64_t>(x)-0x100000000LL);
}
std::int32_t linear(std::int32_t width,std::int32_t row,std::int32_t column) noexcept {
    return signed32(static_cast<std::uint32_t>(width)*static_cast<std::uint32_t>(row)+static_cast<std::uint32_t>(column));
}
std::uint64_t tile_address(std::uint64_t begin,std::int32_t index) noexcept {
    return begin+static_cast<std::uint64_t>(static_cast<std::int64_t>(index)*152);
}
}
bool IsJammer(const TileFields& t) noexcept {return t.foreground==226;}
bool IsPunchJammer(const TileFields& t) noexcept {return t.foreground==1276;}
bool IsZombieJammer(const TileFields& t) noexcept {return t.foreground==1278;}
bool IsConsumableJammer(const TileFields& t) noexcept {return t.foreground==3616;}
bool IsLightningCloud(const TileFields& t) noexcept {return t.foreground==7202;}
bool IsArchitectMachine(const TileFields& t) noexcept {return t.foreground==6282;}
bool IsDimensionBlock(const TileFields& t) noexcept {return t.foreground==6156;}
bool IsDropJammer(const TileFields& t) noexcept {return t.foreground==4758;}
bool IsAlwaysCollidable(const TileFields& t) noexcept {return t.field_14==1;}

// The native vector accesses are unchecked; valid index required in this model.
std::int32_t GetIDOfPersonWithAccessToLock(const TileExtraFields& s,int i) {return s.access_ids[static_cast<std::size_t>(i)];}
void ChangeLockAccessID(TileExtraFields& s,int i,std::int32_t id) {s.access_ids[static_cast<std::size_t>(i)]=id;}
void ZeroPersonAccessID(TileExtraFields& s,int i) {s.access_ids[static_cast<std::size_t>(i)]=0;}
int GetNegativeIDOfAccess(const TileExtraFields& s) {
    for(std::size_t i=0;i<s.access_ids.size();++i)
        if(s.access_ids[i]<0) return static_cast<int>(i);
    return -1;
}
std::int32_t GetGrowth(TileExtraFields& s,const FinalizeGrowth& finalize) {finalize(s,0);return s.growth_2c;}
void SetGrowth(TileExtraFields& s,std::int32_t v,const FinalizeGrowth& finalize) {finalize(s,0);s.growth_2c=v;}
std::int32_t GetTamagotchiFood(TileExtraFields& s,const FinalizeGrowth& finalize) {
    if(s.type_08!=31) return 0;
    finalize(s,0);return s.food_78_0;
}
std::int32_t GetTamagotchiWater(TileExtraFields& s,const FinalizeGrowth& finalize) {
    if(s.type_08!=31) return 0;
    finalize(s,0);return s.water_78_4;
}
void SetTimerToNow(TileExtraFields& s,const std::function<std::uint32_t()>& tick) {s.timer_28=tick();}
bool NeedToStoreCharFlags(std::int32_t item,std::uint16_t field) noexcept {
    return field>=4&&(item==5712||item==10044);
}

std::uint64_t GetTileSafe(const MapFields& m,std::int32_t x,std::int32_t y) noexcept {
    if(x<0||y<0||x>=m.width||y>=m.height) return 0;
    return tile_address(m.begin_18,linear(m.width,y,x));
}
std::uint64_t GetTileByMapIndexSafe(const MapFields& m,std::int32_t i) noexcept {
    if(i<0) return 0;
    // Original multiplies ((end-begin)>>3) by inverse of 19 in W arithmetic.
    const auto count=signed32(static_cast<std::uint32_t>((m.end_20-m.begin_18)>>3)*0x286bca1bu);
    if(i>count) return 0;
    // Note: native comparison accepts i == count (one-past-end).
    return tile_address(m.begin_18,i);
}
std::uint64_t GetMiddleTile(const MapFields& m) noexcept {
    return tile_address(m.begin_18,linear(m.width,m.height/2,m.width/2));
}
std::uint64_t GetRandomTileOnRow(MapFields& m,std::int32_t row,const std::function<std::int32_t(std::int32_t)>& random) {
    const auto column=random(m.width);
    // Reload width and begin after the callback, as observed in the native function.
    return tile_address(m.begin_18,linear(m.width,row,column));
}
int CalcDistanceAStar(const TileFields& from,const TileFields& to) noexcept {
    // The first native Tile* argument is unused; these are the second and third.
    const auto dx=std::abs(static_cast<int>(to.x)-from.x);
    const auto dy=std::abs(static_cast<int>(to.y)-from.y);
    return 2*(dx+dy)-std::min(dx,dy);
}
bool CanTreeGrowHere(const MapFields& m,const TileFields& t,const std::function<bool(std::uint64_t)>& collidable) {
    const auto below=GetTileSafe(m,t.x,static_cast<int>(t.y)+1);
    return below!=0&&collidable(below);
}
void ChooseVisual(const MapFields& m,int x,int y,const std::function<void(std::uint64_t)>& choose) {
    choose(GetTileSafe(m,x,y));
}
void CalculateXYByArea(const MapFields& m,int visual,IntVec2& start,IntVec2& end) noexcept {
    const auto last_row=signed32(static_cast<std::uint32_t>(m.height)-1u);
    start={0,visual==2?last_row/2:0};
    end={m.width,visual==1?last_row/2:last_row};
}

bool AnzuWeatherActive(const WorldFlags& s) noexcept {return (s.field_e0|4u)==4u;}
bool UserMusicIsEnabled(const WorldFlags& s) noexcept {
    return s.lock_present&&(s.extra_flags_09&0x10)==0;
}
bool MusicBlockRenderingIsEnabled(const WorldFlags& s) noexcept {
    return !s.lock_present||!s.extra_present||(s.extra_flags_09&0x20)==0;
}
void CheckGuildBackground(std::uint32_t field,const std::function<void(int)>& force) {
    if(field==41) force(41);
}
void RenderMusicBlockOverlay(const WorldFlags& s,int current,std::uint32_t field,const std::function<void(int)>& render) {
    if(current!=-1&&(MusicBlockRenderingIsEnabled(s)||field!=0)) render(current);
}
bool IsDisguised(std::uint64_t tile,const std::vector<std::uint64_t>& list) noexcept {
    return tile!=0&&std::find(list.begin(),list.end(),tile)!=list.end();
}
void AddHumanMusicSource(HumanMusicSource& s,float x,float y,int id,const std::function<std::uint32_t()>& tick) {
    s.x=x;s.y=y;s.id=id;s.until_tick=tick()+1500u;
}
void InitWeather(const std::function<void()>& clear,const std::function<int()>& weather,const std::function<void(int)>& force) {
    clear();force(weather());
}
void UpdateShowRegionInfo(bool& flag,const std::function<void()>& extractor,const std::function<void()>& counters,const std::function<void()>& shelves) {
    extractor();counters();shelves();flag=true;
}

std::uint32_t GetTickTimingSystem(const BaseAppFields& s,int system) noexcept {return system==0?s.tick_1cc:s.tick_1d4;}
std::uint64_t GetTouch(const BaseAppFields& s,std::int32_t i) noexcept {
    return s.touches_998+static_cast<std::uint64_t>(static_cast<std::int64_t>(std::min(i,11))*48);
}
bool IsTradeMenuActive(std::uint64_t trade) noexcept {return trade!=0;}
std::int32_t GetQuickToolInSlot(const std::vector<std::int16_t>& slots,int index) {return slots[static_cast<std::size_t>(index)];}
void OnForceTradeEnd(std::uint64_t trade,const std::function<void(std::uint64_t)>& f) {if(trade) f(trade);}
void OnClearNPCMessage(std::uint64_t self,const std::function<void(std::uint64_t)>& f) {f(self+0x1c0);}
void OnClearAllTutorialArrows(std::uint64_t self,const std::function<void(std::uint64_t)>& f) {f(self+0x1f0);}
void OnResetInventoryPosRequest(const std::function<void()>& f) {f();}
void OnFailedToEnterWorld(const std::function<void()>& f) {f();}
void OnDisableIAPScreen(const std::function<void()>& f) {f();}
void OnProgressUIPlayAnim(const std::function<void()>& f) {f();}
void SetBGWithWorldPointer(std::uint16_t a,std::uint16_t b,std::uint64_t world,const std::function<void(std::uint16_t,std::uint16_t,std::uint64_t)>& f) {
    if(world) f(a,b,world);
}
void SetWithWorldPointer(std::uint16_t a,std::uint16_t b,std::uint64_t world,bool flag,const std::function<void(std::uint16_t,std::uint16_t,std::uint64_t,bool)>& f) {
    if(world) f(a,b,world,flag);
}
bool VariantNotEqual(const std::function<std::uint32_t()>& equal) {return ((~equal())&1u)!=0;}
}
