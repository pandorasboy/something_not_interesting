#include "gt403/native_batch5.hpp"
#include <algorithm>
#include <limits>
#include <numeric>
namespace gt403 {
bool IsDonationBox(bool p,std::uint8_t t) noexcept{return p&&t==12;}
bool IsMannequin(bool p,std::uint8_t t) noexcept{return p&&t==14;}
bool IsDressup(bool p,std::uint8_t t) noexcept{return p&&t==19;}
bool IsToyBox(bool p,std::uint8_t t) noexcept{return p&&t==13;}
bool IsBulletin(bool p,std::uint8_t t) noexcept{return p&&t==7;}
bool IsAchievementBlock(bool p,std::uint8_t t) noexcept{return p&&t==10;}
bool IsTree(bool p,std::uint8_t t) noexcept{return p&&t==4;}
bool IsSolar(bool p,std::uint8_t t) noexcept{return p&&t==26;}
bool IsCrystal(bool p,std::uint8_t t) noexcept{return p&&t==20;}
bool IsProvider(bool p,std::uint8_t t) noexcept{return p&&t==9;}
namespace {
std::int32_t s32(std::uint32_t x) noexcept{return x<=0x7fffffffu?static_cast<std::int32_t>(x):static_cast<std::int32_t>(static_cast<std::int64_t>(x)-0x100000000LL);}
}
int GetTamagotchiSick(TileExtraFields& e,const FinalizeGrowth& f){if(e.type_08!=31)return 0;f(e,0);return e.sick_78_c;}
void ModGrowth(TileExtraFields& e,int delta,int maximum,const FinalizeGrowth& finalize){
    finalize(e,0);
    std::uint32_t value=static_cast<std::uint32_t>(e.growth_2c);
    if(delta>=1){
        finalize(e,static_cast<std::uint32_t>(delta)*1000u);
        value=static_cast<std::uint32_t>(e.growth_2c);
    }else{
        const bool reversed=e.type_08<=50&&((0x4004008000000ULL>>e.type_08)&1);
        value=reversed?value-static_cast<std::uint32_t>(delta):value+static_cast<std::uint32_t>(delta);
        if(!reversed&&s32(value)<0){e.growth_2c=0;return;}
        e.growth_2c=s32(value);
    }
    e.growth_2c=s32(std::min(value,static_cast<std::uint32_t>(maximum)));
}
void GivePersonAccessToLockID(TileExtraFields& e,int id){e.access_ids.push_back(id);}
int GetTruePeopleWithAccessToLockCount(const TileExtraFields& e) noexcept{return static_cast<int>(std::count_if(e.access_ids.begin(),e.access_ids.end(),[](int id){return id>0;}));}
void CopyLock(LockCopyFields& dst,const LockCopyFields& src){
    // Native source and destination must be distinct; appends, does not clear or deduplicate.
    dst.flags_09=src.flags_09;dst.owner_0c=src.owner_0c;
    for(std::size_t i=0;i<src.extra.access_ids.size();++i) GivePersonAccessToLockID(dst.extra,src.extra.access_ids[i]);
    dst.field_b0=src.field_b0;
}
int GetCurrentWeather(std::uint8_t flags,std::uint32_t index) noexcept {
    for(unsigned bit=2;bit<=4;++bit) if(flags&(1u<<bit)){if(index==0)return 38+static_cast<int>(bit)-2;--index;}
    return 0;
}
void SetItemID(std::uint16_t& fg,std::uint16_t flag,std::uint16_t& field,std::uint16_t offset,std::uint16_t id) noexcept{fg=id;field=static_cast<std::uint16_t>(static_cast<unsigned>(flag)+id+offset);}
int FindShortestOpenTileAStar(const TileFields& target,const std::vector<TileFields>& open) noexcept{
    int best=-1,index=-1;
    for(std::size_t i=0;i<open.size();++i){const int d=CalcDistanceAStar(target,open[i]);if(best==-1||d<best){best=d;index=static_cast<int>(i);}}
    return index;
}
void PickVisualsAroundTile(MapFields& m,int x,int y,const std::function<void(std::uint64_t)>& f){
    // Ordinary coordinates with no signed endpoint overflow.
    for(int col=x-1;col<=x+1;++col)for(int row=y-1;row<=y+1;++row)f(GetTileSafe(m,col,row));
}
void ChooseVisualsForEntireMap(MapFields& m,const std::function<void(std::uint64_t)>& f){
    for(int x=0;x<m.width;++x)for(int y=0;y<m.height;++y)f(GetTileSafe(m,x,y));
}
Vec2 GetRandomEmptySpotWorld(MapFields& m,const std::function<int(int,int)>& random,const std::function<bool(std::uint64_t)>& collidable){
    for(unsigned i=0;i<2000;++i){
        const int x=random(0,m.width),y=random(0,m.height);
        const auto n=s32(static_cast<std::uint32_t>(m.width)*static_cast<std::uint32_t>(y)+static_cast<std::uint32_t>(x));
        const auto a=m.begin_18+static_cast<std::uint64_t>(static_cast<std::int64_t>(n)*152);
        if(!collidable(a))return {static_cast<float>(x)*32.f,static_cast<float>(y)*32.f};
    }
    return {0.f,0.f};
}
void RemoveAllTilesFromThisLock(MapFields& m,const std::function<std::uint16_t()>& lock_index,const std::function<std::uint16_t(std::uint64_t)>& parent,const std::function<void(std::uint64_t)>& clear){
    for(std::uint64_t i=0;i<(m.end_20-m.begin_18)/152;++i){
        const auto a=m.begin_18+i*152;const auto p=parent(a);if(p==lock_index())clear(a);
    }
}
int ScanTilesMem(bool mode,const std::function<void(int&,bool,bool,std::uint16_t,int,bool&)>& serialize){int bytes=0;bool flag=false;serialize(bytes,true,mode,21,0,flag);return bytes;}
IntVec2 Negate(IntVec2 v) noexcept{return {s32(0u-static_cast<std::uint32_t>(v.x)),s32(0u-static_cast<std::uint32_t>(v.y))};}
Vec2 Negate(Vec2 v) noexcept{return {-v.x,-v.y};}
void ScaleInPlace(Vec2& v,float k) noexcept{v.x*=k;v.y*=k;}
Vec2 Scale(Vec2 v,float k) noexcept{ScaleInPlace(v,k);return v;}
void ScaleInPlace(DoubleVec2& v,double k) noexcept{v.x*=k;v.y*=k;}
void AddScalarInPlace(UIntVec2& v,std::uint32_t k) noexcept{v.x+=k;v.y+=k;}
UIntVec2 AddScalar(UIntVec2 v,std::uint32_t k) noexcept{AddScalarInPlace(v,k);return v;}
void SubScalarInPlace(UIntVec2& v,std::uint32_t k) noexcept{v.x-=k;v.y-=k;}
UIntVec2 SubScalar(UIntVec2 v,std::uint32_t k) noexcept{SubScalarInPlace(v,k);return v;}
void MulScalarInPlace(UIntVec2& v,std::uint32_t k) noexcept{v.x*=k;v.y*=k;}
float GetMaxZoomForThisScreenSize(const std::function<float()>& best){return best()*.5f;}
bool HasGrowpedia(bool present,std::uint8_t f) noexcept{return present&&(f&0x80)==0;}
void SetTradeItemSelected(int& cur,std::uint64_t menu,int id,const std::function<void(std::uint64_t,int)>& set){if(cur!=id){cur=id;if(menu)set(menu,id);}}
bool WasMouseInputHandled(std::uint64_t begin,std::uint64_t end,int index,const TrackError& err,const std::function<bool(std::uint64_t)>& handled){
    const auto addr=GetMouseInputTrackInfo(begin,end,index,err);return addr&&handled(addr);
}
unsigned GetTotalActiveTouches(const std::array<std::uint8_t,12>& a) noexcept{
    // Assembly sums eleven raw bytes, not twelve booleans.
    return std::accumulate(a.begin(),a.begin()+11,0u);
}
void ResetTouches(const std::function<bool(unsigned)>& active,const std::function<void(unsigned)>& log,const std::function<Vec2(unsigned)>& pos,const std::function<void(int,Vec2,int,int,int)>& send){
    for(unsigned i=0;i<12;++i)if(active(i)){log(i);send(1,pos(i),static_cast<int>(i),0,0);}
}
void OnEnterBackground(bool& pending,const std::function<int()>& platform,const std::function<void()>& a,const std::function<void()>& b,const std::function<void()>& audio,const std::function<void()>& query){
    if(!pending){pending=true;if(platform()!=4){a();b();}}
    audio();query();
}
void UpdateBaseApp(const std::function<void()>& timer,const std::function<std::uint64_t()>& message,const std::function<void(std::uint64_t)>& update_message,const std::function<std::uint64_t()>& audio,const std::function<void(std::uint64_t)>& update_audio,const std::function<void()>& signal){
    timer();if(message())update_message(message());if(audio())update_audio(audio());signal();
}
std::vector<std::string> GetCommandLineParms(const std::vector<std::string>& v){return v;}
void OnRemoveGameLogic(const std::function<void()>& f){f();}
void SetVariant(const std::function<void()>& f){f();}
void OnAchievementCompleted(std::uint32_t& type,std::uint32_t& value,bool has_signal,const std::function<void()>& notify){
    if(type==0){type=9;value=0;if(has_signal)notify();}
}
void CountObelisks(std::uint32_t& count,int w,int h,const std::function<std::uint64_t()>& base,const std::function<std::uint16_t(std::uint64_t)>& id,const std::function<std::uint32_t(std::uint64_t)>& deadline,const std::function<std::uint32_t()>& tick){
    count=0;const int n=s32(static_cast<std::uint32_t>(w)*static_cast<std::uint32_t>(h));
    for(int i=0;i<n;++i){const auto tile=base()+static_cast<std::uint64_t>(i)*152;if(id(tile)!=974)continue;
        const auto first=deadline(tile);if(first<=tick())continue;
        const auto second=deadline(tile);if(s32(second-tick())>=1)++count;
    }
}
}
