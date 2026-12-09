#include "gt403/native_batch7.hpp"
#include <algorithm>
#include <cstring>
#include <utility>
namespace gt403 {
namespace {
std::int32_t signed_word(std::uint32_t x) noexcept {
    return x<=0x7fffffffu?static_cast<std::int32_t>(x):static_cast<std::int32_t>(static_cast<std::int64_t>(x)-0x100000000LL);
}
std::uint32_t word(int x) noexcept{return static_cast<std::uint32_t>(x);}
std::uint16_t shadow(const TileFlagState& t,std::uint16_t offset) noexcept{return static_cast<std::uint16_t>(static_cast<unsigned>(t.foreground)+t.flags+offset);}
std::uint64_t address(const MapFields& m,std::uint64_t i) noexcept{return m.begin_18+i*152u;}
std::uint64_t count(const MapFields& m) noexcept{return (m.end_20-m.begin_18)/152;}
std::uint64_t xy_address(const MapFields& m,int x,int y) noexcept{
    const auto index=signed_word(word(m.width)*word(y)+word(x));
    return m.begin_18+static_cast<std::uint64_t>(static_cast<std::int64_t>(index)*152);
}
}
UIntVec2 Multiply(UIntVec2 v,std::uint32_t n) noexcept{return {v.x*n,v.y*n};}
UIntVec2 Divide(UIntVec2 v,std::uint32_t n) noexcept{return n?UIntVec2{v.x/n,v.y/n}:UIntVec2{0,0};}
void AddScalarInPlace(IntVec2& v,int n) noexcept{v=Add(v,n);}
IntVec2 Add(IntVec2 a,IntVec2 b) noexcept{return {signed_word(word(a.x)+word(b.x)),signed_word(word(a.y)+word(b.y))};}
IntVec2 Add(IntVec2 v,int n) noexcept{return Add(v,IntVec2{n,n});}
void SubScalarInPlace(IntVec2& v,int n) noexcept{v=Subtract(v,n);}
IntVec2 Subtract(IntVec2 a,IntVec2 b) noexcept{return {signed_word(word(a.x)-word(b.x)),signed_word(word(a.y)-word(b.y))};}
IntVec2 Subtract(IntVec2 v,int n) noexcept{return Subtract(v,IntVec2{n,n});}
void MulScalarInPlace(IntVec2& v,int n) noexcept{v=Multiply(v,n);}
IntVec2 Multiply(IntVec2 a,IntVec2 b) noexcept{return {signed_word(word(a.x)*word(b.x)),signed_word(word(a.y)*word(b.y))};}
IntVec2 Multiply(IntVec2 v,int n) noexcept{return Multiply(v,IntVec2{n,n});}
float Dot(Vec2 a,Vec2 b) noexcept{const float x=a.x*b.x,y=a.y*b.y;return x+y;}

bool IsDeathTrapWall(const TileFields& t) noexcept{return t.foreground==6154||t.foreground==8528;}
bool IsSucker(bool p,std::uint8_t t) noexcept{return p&&(t==62||t==71);}
Vec2 GetPosInWorldCoordinates(const TileFields& t) noexcept{return {static_cast<float>(t.x)*32.f,static_cast<float>(t.y)*32.f};}
Vec2 GetCenterInWorldCoordinates(const TileFields& t) noexcept{auto p=GetPosInWorldCoordinates(t);return {p.x+16.f,p.y+16.f};}
void SetFlag(TileFlagState& t,std::uint16_t mask,std::uint16_t offset) noexcept{t.flags=static_cast<std::uint16_t>(t.flags|mask);t.field_5a=shadow(t,offset);}
void RemoveFlag(TileFlagState& t,std::uint16_t mask,std::uint16_t offset) noexcept{t.flags=static_cast<std::uint16_t>(t.flags&~mask);t.field_5a=shadow(t,offset);}
void ToggleFlag(TileFlagState& t,std::uint16_t mask,std::uint16_t offset) noexcept{t.flags=static_cast<std::uint16_t>(t.flags^mask);t.field_5a=shadow(t,offset);}
bool ShadowFailed(const TileFlagState& t,std::uint16_t offset) noexcept{return t.field_5a!=shadow(t,offset);}
std::uint16_t GetTileParentIncludingWorldLocks(std::uint16_t parent,bool present,std::uint16_t index) noexcept{return parent?parent:present?index:0;}
std::uint64_t GetTileParentPointerIncludingWorldLocks(const MapFields& m,std::uint16_t parent,bool present,std::uint16_t index) noexcept{
    const auto p=GetTileParentIncludingWorldLocks(parent,present,index);return p?GetTileByMapIndexSafe(m,p):0;
}
void CopyTileLock(std::uint16_t& dst,std::uint16_t src,LockCopyFields* extra,const LockCopyFields& source){
    if(extra&&extra->extra.type_08==3){dst=src;CopyLock(*extra,source);}
}
bool IsEditable(const TileFields& t,const std::function<std::uint64_t()>& table,const std::function<bool(std::uint64_t)>& editable){
    const auto base=table();return editable(base+static_cast<std::uint64_t>(t.foreground)*1136);
}

std::uint64_t FindNextTileByItemID(MapFields& m,int item,std::uint32_t& index,const ReadItemId& read){
    for(auto i=index;i<count(m);++i){
        if(static_cast<int>(read(address(m,i)))==item){index=i+1;return address(m,i);}
    }
    index=0;return 0;
}
std::uint64_t FindNextTileThatCanFossilize(MapFields& m,std::uint32_t& index,bool mode,const ReadItemId& read,const IsFossilRock& fossil){
    for(auto i=index;i<count(m);++i){
        const auto id=read(address(m,i));
        if(fossil(id,mode)){index=i+1;return address(m,i);}
    }
    index=0;return 0;
}
void RemoveTooManyFossils(MapFields& m,const ReadItemId& read,const IsFossilRock& fossil,const std::function<int(int)>& regular,const std::function<void(std::uint64_t,std::uint16_t)>& set){
    for(std::uint32_t i=0;i<count(m);++i){
        const auto id=read(address(m,i));
        if(fossil(id,true)){
            const auto tile=address(m,i);
            if(!tile)return;
            set(tile,static_cast<std::uint16_t>(regular(read(tile))));
        }
    }
}
unsigned GetLockCountWithThisOwner(MapFields& m,int owner,const std::function<bool(std::uint64_t)>& is_lock,const std::function<const LockCopyFields*(std::uint64_t)>& extra){
    unsigned result=0;
    for(std::uint32_t i=0;i<count(m);++i)if(is_lock(address(m,i))){
        const auto* e=extra(address(m,i));if(e&&e->owner_0c==word(owner))++result;
    }
    return result;
}
void RebuildIndexes(MapFields& m,const std::function<void(std::uint64_t,int,int,MapFields&)>& build,const std::function<void(std::uint64_t)>& choose){
    // Native first calls BuildCache with full coordinates, then re-reads
    // dimensions and uses unsigned 16-bit coordinates for ChooseVisual.
    for(int x=0;x<m.width;++x)for(int y=0;y<m.height;++y){
        build(xy_address(m,x,y),x,y,m);
        choose(GetTileSafe(m,static_cast<std::uint16_t>(x),static_cast<std::uint16_t>(y)));
    }
}
void FillMap(MapFields& m,int fg,int bg,const std::function<std::uint64_t()>& world,const std::function<void(std::uint64_t,std::uint16_t,std::uint16_t,std::uint64_t,bool)>& set,const std::function<void(std::uint64_t,std::uint16_t,std::uint16_t,std::uint64_t)>& set_bg){
    for(std::uint32_t i=0;i<count(m);++i){
        if(fg!=-1){const auto w=world();set(address(m,i),static_cast<std::uint16_t>(fg),0,w,false);}
        if(bg!=-1){const auto w=world();set_bg(address(m,i),static_cast<std::uint16_t>(bg),0,w);}
    }
}
void ClearTileMap(MapFields& m,const std::function<void(std::uint64_t)>& clear,const std::function<std::uint64_t(std::uint64_t)>& extra90,const std::function<void(std::uint64_t)>& destroy,const std::function<void(std::uint64_t)>& zero_extra){
    const auto begin=m.begin_18,end=m.end_20;
    m.width=m.height=0;
    // The original captures the vector bounds before calling Tile::Clear.
    for(auto p=begin;p!=end;p+=152){
        clear(p);const auto e=extra90(p);if(e)destroy(e);zero_extra(p);
    }
    m.end_20=begin;
}
bool IsThisBGAndFlipMatches(const MapFields& m,int x,int y,int bg,bool flip,const ReadItemId& read_bg,const FlagRead& flags){
    const auto p=GetTileSafe(m,x,y);
    if(!p)return true;
    const auto item=read_bg(p);
    if(item&&(flags(p)&0x800))return true;
    return item==bg&&((flags(p)&0x20)!=0)==flip;
}
bool IsThisSteampunk(const MapFields& m,int x,int y,const ReadItemId& read,const FlagRead& flags,const std::function<bool(std::uint64_t)>& accepts,const std::function<std::uint32_t(std::uint64_t)>& field14){
    const auto p=GetTileSafe(m,x,y);
    if(!p)return false;
    if(read(p)&&(read(p)&1u)==0&&(flags(p)&0x800))return true;
    return accepts(p)&&field14(p)==1&&read(p)!=3498;
}

float VariantModel::Float(unsigned lane) const noexcept{float f;std::memcpy(&f,&words[lane],4);return f;}
void VariantModel::StoreFloat(unsigned lane,float f) noexcept{std::memcpy(&words[lane],&f,4);}
VariantModel::VariantModel(const std::string& value){Set(value);}
VariantModel::VariantModel(std::string&& value){Set(std::move(value));}
void VariantModel::Set(const std::string& value){type=2;text=value;auto signal=changed;if(signal&&*signal)(*signal)(*this);}
void VariantModel::Set(std::string&& value){type=2;text=std::move(value);auto signal=changed;if(signal&&*signal)(*signal)(*this);}
void VariantModel::ClearConnections(){changed.reset();}
bool VariantModel::operator==(const VariantModel& b) const{
    if(type!=b.type)return false;
    switch(type){
        case 0:return true;
        case 1:return Float(0)==b.Float(0);
        case 2:return text==b.text;
        case 3:case 4:case 8:{
            const unsigned lanes=type==3?2:type==4?3:4;
            for(unsigned i=0;i<lanes;++i)if(Float(i)!=b.Float(i))return false;
            return true;
        }
        case 5:case 9:return words[0]==b.words[0];
        case 6:case 7:return pointer_08==b.pointer_08;
        default:return false;
    }
}
VariantModel& VariantModel::operator-=(const VariantModel& b){
    if(type!=b.type)return *this;
    switch(type){
        case 1:case 3:case 4:{
            const unsigned lanes=type==1?1:type==3?2:3;
            for(unsigned i=0;i<lanes;++i)StoreFloat(i,Float(i)-b.Float(i));
            break;
        }
        case 5:case 9:words[0]-=b.words[0];break;
        default:return *this;
    }
    auto signal=changed;if(signal&&*signal)(*signal)(*this);
    return *this;
}


VariantModel::VariantModel(const VariantModel& b)
    :type(b.type),pointer_08(b.pointer_08),words(b.words),text(b.text) {}
VariantModel::Signal* VariantModel::GetSigOnChanged(){
    if(!changed)changed=std::make_shared<Signal>();
    return changed.get();
}
void VariantModel::Set(const VariantModel& b){
    const auto emit=[this]{auto signal=changed;if(signal&&*signal)(*signal)(*this);};
    const auto tag=b.type;
    switch(tag){
        case 1:case 5:case 9:type=tag;words[0]=b.words[0];break;
        case 2:type=2;text=b.text;break;
        case 3:case 4:case 8:{
            type=tag;const unsigned lanes=tag==3?2:tag==4?3:4;
            for(unsigned i=0;i<lanes;++i)words[i]=b.words[i];
            break;
        }
        case 6:case 7:type=tag;pointer_08=b.pointer_08;break;
        default:emit();return;
    }
    // A successful typed copy emits twice, reloading the signal after the first.
    emit();emit();
}
VariantModel& VariantModel::operator+=(const VariantModel& b){
    if(type!=b.type)return *this;
    switch(type){
        case 1:case 3:case 4:{
            const unsigned lanes=type==1?1:type==3?2:3;
            for(unsigned i=0;i<lanes;++i)StoreFloat(i,Float(i)+b.Float(i));
            break;
        }
        case 2:text+=b.text;break;
        case 5:case 9:words[0]+=b.words[0];break;
        default:return *this;
    }
    auto signal=changed;if(signal&&*signal)(*signal)(*this);return *this;
}

void FinalizeTileGrowth(GrowthFields& s,std::uint32_t ms,const std::function<std::uint32_t()>& tick){
    auto& t=s.tile;
    if(t.type_08<64&&(0x801128100104c000ULL&(1ULL<<t.type_08)))return;
    // Both clock queries occur even when explicit elapsed milliseconds is supplied.
    const auto first=tick();const auto old_timer=t.timer_28;const auto second=tick();
    const auto elapsed=ms?ms:first-old_timer;
    const auto new_timer=ms?t.timer_28:second-elapsed%1000u;
    auto secs=elapsed/1000u;
    const auto type=t.type_08;
    auto growth=word(t.growth_2c);
    const auto store_growth=[&](std::uint32_t value){growth=value;t.growth_2c=signed_word(value);};
    if(type==27||type==38||type==50){
        store_growth(secs>growth?0:growth-secs);
        t.timer_28=new_timer;return;
    }
    if(type==31&&s.pet_present){
        const auto old_flags=s.flags_09;
        auto food=word(t.food_78_0),water=word(t.water_78_4);
        const auto deficit=std::max(food<=secs?secs-food:0u,water<=secs?secs-water:0u);
        t.food_78_0=signed_word(food>secs?food-secs:0);
        t.water_78_4=signed_word(water>secs?water-secs:0);
        auto sick=word(t.sick_78_c);
        if(sick){sick+=secs;t.sick_78_c=signed_word(sick);}
        else if(deficit){
            sick=deficit;t.sick_78_c=signed_word(sick);
            if(secs>sick)s.field_34+=secs-sick;
        }
        constexpr std::uint32_t limit=0x15180;
        auto flags=old_flags;
        if(sick>limit){flags=static_cast<std::uint8_t>(flags|1);s.flags_09=flags;}
        if(!ms)s.field_0c-=secs;
        if(ms||signed_word(s.field_0c)<=0){s.field_0c=0;s.flag_30=0;}
        if(!(old_flags&1)){
            const auto previous=growth;
            store_growth(growth+secs);
            if(growth>=0x1a5e01){flags=static_cast<std::uint8_t>(flags|1);s.flags_09=flags;}
            if(!sick&&growth>=limit){
                const auto added=previous>=limit?secs:growth-limit;
                const auto sum=s.field_34+added;
                s.field_34=signed_word(sum)<static_cast<int>(limit)?sum:limit;
            }
        }else s.flag_30=0;
        t.timer_28=new_timer;return;
    }
    if(type==61&&s.incubation){
        auto& i=*s.incubation;
        if(i.flag_11||i.flag_24)return;
        const auto cost=i.field_1c*secs;
        if(i.field_04>=cost)i.field_04-=cost;
        else{
            const auto deficit=cost-i.field_04;
            i.field_14+=i.field_1c?deficit/i.field_1c:0;
            i.field_04=0;
            if(i.field_14>i.field_20)i.flag_11=1;
        }
    }
    store_growth(growth+secs);
    t.timer_28=new_timer;
    if(type==55&&growth&&signed_word(s.field_34)>=1){
        // Native vector is traversed as pairs. Only odd positions are changed.
        const auto even_size=t.access_ids.size()&~std::size_t{1};
        for(std::size_t i=1;i<even_size;i+=2)
            t.access_ids[i]=signed_word(word(t.access_ids[i])+s.field_34*growth);
        store_growth(0);
    }
}

void KillBaseApp(AppShutdownState& s,const std::function<void()>& destroy){s.flag_1ba=0;s.flag_a00=1;destroy();}
void AddCommandLineParm(std::vector<std::string>& v,const std::string& p){v.push_back(p);}
std::string GetAppVersion(const std::string& value){return value;}
bool IsInFTUE(bool flag,bool player,std::uint8_t bits) noexcept{return flag||(player&&(bits&0x80));}
bool ShouldHideWorldQuit(bool flag,bool player,std::uint8_t bits) noexcept{return !flag&&player&&(bits&0x80);}
void OnRestorePurchases(const std::function<PurchaseState&()>& app,const std::function<void(std::uint64_t)>& sync){app().field_cd8=true;sync(app().manager);}
void OnPacketRequiringReplySent(std::uint32_t& value,const std::function<std::uint32_t()>& tick){if(!value)value=tick();}
void OnGotPacketReply(std::uint32_t& tick,bool& flag,std::uint64_t world,const std::function<void()>& send){tick=0;if(flag&&world){send();flag=false;}}
void TimeSetSecondsFromServer(ServerTimeState& s,int value,const std::function<std::uint32_t(int)>& tick){s.seconds=value;s.tick=tick(0);s.valid=true;}
void KillTradeMenu(std::uint64_t& menu,const std::function<void(std::uint64_t)>& hide,const std::function<void(std::uint64_t)>& destroy){if(menu){hide(menu);if(menu){destroy(menu);menu=0;}}}
void ClearTabStatics(std::map<std::string,int>& map){map.clear();}
void OnHideMissionTimer(bool variant,const std::function<std::uint64_t()>& root,const std::function<void(std::uint64_t,bool)>& set){const auto first=root();if(variant&&first)set(root(),false);}
void InitAndroidAudioState(NativeAudioPlaybackState& s,const std::function<void()>& base){base();s.cache.clear();s.music_channel=0x0bebc200u;s.master=1.f;}
bool DeleteSoundObjectByFileName(NativeAudioPlaybackState& s,const std::string& filename){
    for(auto i=s.cache.begin();i!=s.cache.end();++i)if(i->filename==filename){s.cache.erase(i);return true;}
    return false;
}
}
