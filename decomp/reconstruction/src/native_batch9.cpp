#include "gt403/native_batch9.hpp"
#include <algorithm>
#include <limits>
namespace gt403 {
namespace {
std::int32_t s32(std::uint32_t x) noexcept{return x<=0x7fffffffu?static_cast<std::int32_t>(x):static_cast<std::int32_t>(static_cast<std::int64_t>(x)-0x100000000LL);}
int s16(std::uint32_t x) noexcept{x&=65535;return x<=32767?static_cast<int>(x):static_cast<int>(x)-65536;}
std::uint32_t w(int n) noexcept{return static_cast<std::uint32_t>(n);}
std::uint64_t address(const MapFields& m,std::uint64_t n) noexcept{return m.begin_18+n*152u;}
std::uint64_t count(const MapFields& m) noexcept{return (m.end_20-m.begin_18)/152;}
std::uint64_t xy(const MapFields& m,int x,int y) noexcept{return m.begin_18+static_cast<std::uint64_t>(static_cast<std::int64_t>(s32(w(m.width)*w(y)+w(x)))*152);}
std::uint64_t item_address(std::uint64_t base,std::uint16_t id) noexcept{return base+static_cast<std::uint64_t>(id)*1136;}
void notify(VariantModel& v){const auto signal=v.changed;if(signal&&*signal)(*signal)(v);}
std::uint32_t read_variant(VariantModel& v,std::uint32_t tag){if(v.type==0){v.type=tag;v.words[0]=0;notify(v);}return v.words[0];}
}
void AddScalarInPlace(Vec2& v,float k) noexcept{v=Add(v,k);}
Vec2 Add(Vec2 a,Vec2 b) noexcept{return {b.x+a.x,b.y+a.y};}
Vec2 Add(Vec2 a,float b) noexcept{return {b+a.x,b+a.y};}
void SubScalarInPlace(Vec2& v,float k) noexcept{v=Subtract(v,k);}
Vec2 Subtract(Vec2 a,Vec2 b) noexcept{return {a.x-b.x,a.y-b.y};}
Vec2 Subtract(Vec2 a,float b) noexcept{return {a.x-b,a.y-b};}
Vec2 Multiply(Vec2 a,Vec2 b) noexcept{return {b.x*a.x,b.y*a.y};}
void DivideInPlace(Vec2& v,float k) noexcept{v=Divide(v,k);}
Vec2 Divide(Vec2 a,Vec2 b) noexcept{return {a.x/b.x,a.y/b.y};}
Vec2 Divide(Vec2 a,float b) noexcept{return {a.x/b,a.y/b};}
void AddScalarInPlace(DoubleVec2& a,double b) noexcept{a={b+a.x,b+a.y};}
DoubleVec2 Add(DoubleVec2 a,double b) noexcept{return {a.x+b,a.y+b};}
void SubScalarInPlace(DoubleVec2& a,double b) noexcept{a={a.x-b,a.y-b};}

void SetEffectTimer(TileRuntimeFields& s,int delta,const TickRead& tick){s.effect_4c=tick()+w(delta);}
void SetBGEffectTimer(TileRuntimeFields& s,int delta,const TickRead& tick){s.bg_effect_60=tick()+w(delta);}
void DeathByMe(TileRuntimeFields& s,const std::function<bool(std::uint16_t)>& deadly,const TickRead& tick){if(deadly(s.flag.foreground))s.death_tick_38=tick();}
bool IsMusicAmplifier(const TileRuntimeFields& s,const std::function<int()>& protocol){return protocol()>=169&&s.flag.foreground==12358;}
bool IsAutoDelete(const TileRuntimeFields& s,const ItemTypeRead& read){return read(s.flag.foreground)==121;}
bool IsCheckpoint(const TileRuntimeFields& s,const ItemTypeRead& read){return read(s.flag.foreground)==27;}
bool IsSwitcheroo(const TileRuntimeFields& s,const ItemTypeRead& read){return read(s.flag.foreground)==31;}
bool IsDeadly(const TileRuntimeFields& s,const ItemTypeRead& read){return read(s.flag.foreground)==6;}
bool IsCollidableServerCheck(const TileRuntimeFields& s) noexcept{
    return !(s.collision_type<=7&&((0xa4u>>s.collision_type)&1u))&&s.collision_12!=0;
}
bool IsCollidable(const TileRuntimeFields& s) noexcept{
    if(s.collision_type==9)return (s.flag.flags&0x40)!=0;
    if(s.collision_type==4)return (s.flag.flags&0x40)==0;
    return s.collision_12!=0;
}
bool IsLockedOrWorldLocked(bool p,std::uint8_t t,std::uint16_t parent,bool lock) noexcept{return (p&&t==3)||parent!=0||lock;}
void SetTileParent(TileRuntimeFields& s,std::uint16_t parent,std::uint16_t offset) noexcept{
    if(parent)SetFlag(s.flag,2,offset);else RemoveFlag(s.flag,2,offset);
    s.parent_6c=parent;
}
void BuildCache(TileRuntimeFields& s,int x,int y,int width) noexcept{
    s.x=static_cast<std::uint8_t>(x);s.y=static_cast<std::uint8_t>(y);
    s.top_left={static_cast<float>(x)*32.f,static_cast<float>(y)*32.f};
    s.bottom_right={s.top_left.x+32.f,s.top_left.y+32.f};
    s.index_0c=static_cast<std::uint16_t>(w(width)*s.y+s.x);
}
std::uint32_t GetItemID(const TileRuntimeFields& s,const std::function<std::uint64_t()>& renderer,const std::function<bool(std::uint64_t)>& disguised){
    if(renderer()&&disguised(renderer())&&s.flag.foreground==0)return s.disguise_84;
    return s.flag.foreground;
}

std::uint64_t FindNextTileOfType(MapFields& m,std::uint32_t type,std::uint32_t& index,MapRecordReader& r){
    for(auto i=index;i<count(m);++i){
        if(static_cast<std::uint16_t>(r.effective_item(address(m,i)))==0)continue;
        const auto tile=address(m,i),table=r.item_table();
        if(r.read32(item_address(table,r.foreground(tile))+4)==type){index=i+1;return address(m,i);}
    }
    index=0;return 0;
}
std::uint64_t FindNextTileWithInfoFlag(MapFields& m,std::uint16_t mask,std::uint32_t& index,MapRecordReader& r){
    for(auto i=index;i<count(m);++i){
        if(static_cast<std::uint16_t>(r.effective_item(address(m,i)))==0)continue;
        const auto tile=address(m,i),table=r.item_table();
        if(r.read16(item_address(table,r.foreground(tile))+0x42)&mask){index=i+1;return address(m,i);}
    }
    index=0;return 0;
}
std::uint64_t FindNextTileByBGID(MapFields& m,std::uint32_t id,std::uint32_t& index,MapRecordReader& r){
    for(auto i=index;i<count(m);++i){
        auto tile=address(m,i);auto table=r.item_table();
        if(item_address(table,r.background(tile))==0)continue;
        tile=address(m,i);table=r.item_table();
        if(r.read32(item_address(table,r.background(tile)))==id){index=i+1;return address(m,i);}
    }
    index=0;return 0;
}
std::uint64_t FindNextFullSolar(MapFields& m,std::uint8_t mask,std::uint32_t& index,MapRecordReader& r){
    for(auto i=index;i<count(m);++i){
        if(!r.is_solar(address(m,i)))continue;
        auto e=r.extra(address(m,i));
        if(!e||(r.growth(e)>>7)<0x2a3u)continue;
        if(r.extra_flags(r.extra(address(m,i)))&mask){index=i+1;return address(m,i);}
    }
    index=0;return 0;
}
bool IsThisAndFlipMatches(const MapFields& m,int x,int y,int fg,bool flip,const std::function<std::uint32_t(std::uint64_t)>& read,const FlagRead& flags){
    const auto p=GetTileSafe(m,x,y);if(!p)return true;
    if(static_cast<std::uint16_t>(read(p))!=0&&(read(p)&1u)==0&&(flags(p)&0x800))return true;
    return static_cast<int>(static_cast<std::uint16_t>(read(p)))==fg&&((flags(p)&0x20)!=0)==flip;
}
bool IsThisBG(const MapFields& m,int x,int y,int bg,int mode,const ReadItemId& read,const FlagRead& flags){
    const auto p=GetTileSafe(m,x,y);if(!p)return true;
    const auto id=read(p);
    if(id&&(flags(p)&0x800))return true;
    if(bg==8930&&mode==0)return id==8928||id==8930;
    if(bg==1194&&mode==2&&(id==10198||id==10196))return true;
    if(bg==3556&&id==9390)return true;
    return id==bg;
}
// Native caller must provide a rectangle whose upper endpoints and generated
// random coordinates fit the allocated map; the native loops do not clamp them.
void FillRect(MapFields& m,IntRect r,int fg,int bg,const std::function<std::uint64_t()>& world,const SetFG& set,const SetBG& set_bg){
    r.top=std::max(r.top,0);r.left=std::max(r.left,0);
    for(int x=r.left;x<r.right;++x)for(int y=r.top;y<r.bottom;++y){
        const auto tile=xy(m,x,y);
        if(fg!=-1)set(tile,static_cast<std::uint16_t>(fg),0,world(),false);
        if(bg!=-1)set_bg(tile,static_cast<std::uint16_t>(bg),0,world());
    }
}
void FillRectRandom(MapFields& m,const IntRect& r,int fg,int bg,std::uint32_t n,const std::function<int(int,int)>& random,const std::function<std::uint64_t()>& world,const SetFG& set,const SetBG& set_bg){
    for(std::uint32_t i=0;i<n;++i){
        const int x=random(r.left,r.right),y=random(r.top,r.bottom);
        if(fg!=-1)set(xy(m,x,y),static_cast<std::uint16_t>(fg),0,world(),false);
        if(bg!=-1)set_bg(xy(m,x,y),static_cast<std::uint16_t>(bg),0,world());
    }
}
void FillBorder(MapFields& m,std::uint16_t fg,const std::function<std::uint64_t()>& world,const SetFG& set){
    // Native deliberately visits both ends even if height/width is one.
    for(int x=0;x<m.width;++x){set(xy(m,x,0),fg,0,world(),false);set(xy(m,x,m.height-1),fg,0,world(),false);}
    for(int y=1;y<m.height-1;++y){set(xy(m,0,y),fg,0,world(),false);set(xy(m,m.width-1,y),fg,0,world(),false);}
}
void SetActiveItem(ActiveItemFields& s,int item,bool flag,const std::function<void(int,int)>& quick,const std::function<void(std::uint64_t,int)>& trade){
    if(item==32&&flag){quick(0,18);return;}
    s.active_288=item;
    if(s.selected_dc){s.selected_dc=0;if(s.menu_2d8)trade(s.menu_2d8,0);}
}
bool HaveBeenWaitingForReplyForMoreThan(std::uint32_t start,int interval,const TickRead& tick){return start!=0&&start+w(interval)<tick();}
void OnFTUEWorldSwitchSetActive(bool& f,VariantModel& v){f=read_variant(v,9)!=0;}
void SetHasAccountSecured(bool& f,VariantModel& v){f=read_variant(v,5)!=0;}
void OnPaw2018SkinColor1Changed(bool& f,VariantModel& v){f=read_variant(v,9)==1;}
void OnPaw2018SkinColor2Changed(bool& f,VariantModel& v){f=read_variant(v,9)==1;}
void OnMagicCompassTrackingItemIDChanged(std::uint32_t& n,VariantModel& v){n=read_variant(v,5);}
void OnReceivedZodiacMode(std::uint32_t& n,VariantModel& v){n=read_variant(v,9);}
void OnSendIAPConfirmation(VariantModel& v,const std::function<void(std::uint32_t)>& kill,const std::function<void()>& save){kill(read_variant(v,9));save();}
void IncrementFunctionPacketCounter(std::map<std::string,std::uint32_t>& counters,const std::string& name){
    const auto found=counters.find(name);
    auto& value=counters[name];value=found==counters.end()?1u:value+1u;
}
void SetupWeatherMascot(std::uint64_t mascot,const std::function<std::uint64_t(int,std::uint32_t&)>& find,const std::function<std::optional<std::uint32_t>()>& extra,const std::function<void(std::uint64_t,std::uint64_t,int,int)>& setup){
    std::uint32_t index=0;
    const auto tile=find(6280,index);
    if(!mascot||!tile)return;
    const auto packed=extra();
    if(packed)setup(mascot,tile,s16(*packed),s16(*packed>>16));
}
}
