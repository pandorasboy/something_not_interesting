#include "gt403/native_batch9.hpp"
#include <cstdlib>
#include <iostream>
#include <cmath>
#include <limits>
using namespace gt403;
#define C(e) do{if(!(e)){std::cerr<<__LINE__<<": " #e <<'\n';std::exit(1);}}while(false)
struct Records:MapRecordReader{
    int tables=0;std::uint64_t base=1000;
    std::vector<std::uint32_t> effective{0,7,9,3,1,0};
    std::vector<std::uint16_t> fg{8,2,3,4,5,0},bg{0,8,2,8,4,1};
    unsigned index(std::uint64_t a){return static_cast<unsigned>((a-base)/152);}
    std::uint32_t effective_item(std::uint64_t a)override{return effective.at(index(a));}
    std::uint16_t foreground(std::uint64_t a)override{return fg.at(index(a));}
    std::uint16_t background(std::uint64_t a)override{return bg.at(index(a));}
    std::uint64_t item_table()override{++tables;return 0x100000;}
    std::uint32_t read32(std::uint64_t a)override{return static_cast<std::uint32_t>((a-0x100000)/1136)*10;}
    std::uint16_t read16(std::uint64_t a)override{return static_cast<std::uint16_t>((a-0x100000)/1136);}
    bool is_solar(std::uint64_t a)override{return index(a)>=2;}
    std::uint64_t extra(std::uint64_t a)override{return index(a)==2?0:a+1;}
    std::uint32_t growth(std::uint64_t a)override{return a==1457?86399u:86400u;}
    std::uint8_t extra_flags(std::uint64_t a)override{return a==1609?4:0;}
};
int main(){
    Vec2 v{3,4};AddScalarInPlace(v,1.f);C(v.x==4&&v.y==5);
    C(Add(v,Vec2{2,3}).y==8&&Add(v,2.f).x==6);SubScalarInPlace(v,1.f);
    C(Subtract(v,Vec2{2,1}).y==3&&Subtract(v,2.f).x==1&&Multiply(v,Vec2{2,3}).y==12);
    DivideInPlace(v,2.f);C(v.x==1.5f&&v.y==2);C(Divide(v,Vec2{3,2}).x==.5f&&Divide(v,2.f).y==1);
    C(std::isinf(Divide(v,0.f).x));DoubleVec2 d{2,3};AddScalarInPlace(d,1.);C(d.y==4&&Add(d,3.).x==6);SubScalarInPlace(d,2.);C(d.x==1&&d.y==2);
    TileRuntimeFields t;t.flag.foreground=12358;int ticks=0;
    SetEffectTimer(t,2,[&]{++ticks;return 0xffffffffu;});C(t.effect_4c==1);
    SetBGEffectTimer(t,-1,[&]{++ticks;return 0u;});C(t.bg_effect_60==0xffffffffu);
    DeathByMe(t,[](auto){return false;},[&]{C(false);return 1u;});
    DeathByMe(t,[](auto id){return id==12358;},[&]{++ticks;return 42u;});C(t.death_tick_38==42&&ticks==3);
    C(!IsMusicAmplifier(t,[]{return 168;})&&IsMusicAmplifier(t,[]{return 169;}));
    C(IsAutoDelete(t,[](auto id){C(id==12358);return 121u;})&&IsCheckpoint(t,[](auto){return 27u;})&&IsSwitcheroo(t,[](auto){return 31u;})&&IsDeadly(t,[](auto){return 6u;}));
    t.collision_12=1;
    for(unsigned type=0;type<12;++type){t.collision_type=type;C(IsCollidableServerCheck(t)==(type!=2&&type!=5&&type!=7));}
    t.collision_type=4;t.flag.flags=0;C(IsCollidable(t));t.flag.flags=0x40;C(!IsCollidable(t));
    t.collision_type=9;C(IsCollidable(t));t.flag.flags=0;C(!IsCollidable(t));
    C(IsLockedOrWorldLocked(true,3,0,false)&&IsLockedOrWorldLocked(false,3,2,false)&&IsLockedOrWorldLocked(false,0,0,true)&&!IsLockedOrWorldLocked(false,3,0,false));
    SetTileParent(t,7,8);C(t.parent_6c==7&&(t.flag.flags&2)&&!ShadowFailed(t.flag,8));
    SetTileParent(t,0,8);C(t.parent_6c==0&&!(t.flag.flags&2)&&!ShadowFailed(t.flag,8));
    BuildCache(t,257,-1,100);C(t.x==1&&t.y==255&&t.index_0c==25501&&t.top_left.x==8224&&t.bottom_right.y==0);
    int reads=0;t.flag.foreground=0;t.disguise_84=0x12345678;
    C(GetItemID(t,[&]{++reads;return 5u;},[](auto p){return p==5;})==0x12345678&&reads==2);
    t.flag.foreground=1;C(GetItemID(t,[]{return 0;},[](auto){C(false);return false;})==1);
    MapFields m{3,2,1000,1000+6*152};Records r;std::uint32_t i=0;
    C(FindNextTileOfType(m,20,i,r)==1152&&i==2&&r.tables==1);
    C(FindNextTileWithInfoFlag(m,1,i,r)==1304&&i==3);
    i=0;C(FindNextTileByBGID(m,80,i,r)==1152&&i==2&&r.tables==6);
    C(FindNextTileByBGID(m,80,i,r)==1456&&i==4);
    C(FindNextTileByBGID(m,99,i,r)==0&&i==0);
    C(FindNextFullSolar(m,4,i,r)==1608&&i==5);C(FindNextFullSolar(m,4,i,r)==0&&i==0);
    auto flags=[](auto){return static_cast<std::uint16_t>(0x800);};
    C(IsThisAndFlipMatches(m,0,0,99,false,[](auto){return 4;},flags));
    C(!IsThisAndFlipMatches(m,0,0,99,false,[](auto){return 3;},flags));
    C(IsThisBG(m,0,0,8930,0,[](auto){return 8928;},[](auto){return 0;}));
    C(IsThisBG(m,0,0,1194,2,[](auto){return 10196;},[](auto){return 0;}));
    C(IsThisBG(m,0,0,3556,9,[](auto){return 9390;},[](auto){return 0;}));
    C(!IsThisBG(m,0,0,8930,1,[](auto){return 8928;},[](auto){return 0;}));
    std::vector<std::uint64_t> seen;auto world=[]{return 5u;};
    auto set=[&](auto a,auto id,auto z,auto p,bool flag){C(id==7&&z==0&&p==5&&!flag);seen.push_back(a);};
    auto bg=[&](auto a,auto id,auto z,auto p){C(id==9&&z==0&&p==5);seen.push_back(a+1);};
    FillRect(m,{-2,-1,2,2},7,9,world,set,bg);
    C((seen==std::vector<std::uint64_t>{1000,1001,1456,1457,1152,1153,1608,1609}));
    seen.clear();FillRectRandom(m,{0,0,3,2},7,9,2,[](int a,int b){C(a==0);return b-1;},world,set,bg);
    C((seen==std::vector<std::uint64_t>{1760,1761,1760,1761}));
    seen.clear();FillBorder(m,7,world,set);C((seen==std::vector<std::uint64_t>{1000,1456,1152,1608,1304,1760}));
    m={3,3,1000,1000+9*152};seen.clear();FillBorder(m,7,world,set);
    C((seen==std::vector<std::uint64_t>{1000,1912,1152,2064,1304,2216,1456,1760}));
    ActiveItemFields a{1,2,3};SetActiveItem(a,32,true,[](auto slot,auto id){C(slot==0&&id==18);},[](auto,auto){C(false);});
    C(a.active_288==1&&a.selected_dc==2);
    SetActiveItem(a,32,false,[](auto,auto){C(false);},[&](auto menu,auto item){C(menu==3&&item==0&&a.active_288==32&&a.selected_dc==0);});
    C(!HaveBeenWaitingForReplyForMoreThan(0,1,[]{C(false);return 0;})&&!HaveBeenWaitingForReplyForMoreThan(7,3,[]{return 10;}));
    C(HaveBeenWaitingForReplyForMoreThan(7,3,[]{return 11;})&&HaveBeenWaitingForReplyForMoreThan(0xffffffffu,2,[]{return 2;}));
    VariantModel x;bool flag=false;unsigned notified=0;
    auto* sig=x.GetSigOnChanged();C(sig==x.GetSigOnChanged());
    *sig=[&](VariantModel& q){++notified;C(q.type==9&&q.words[0]==0);q.words[0]=1;};
    OnFTUEWorldSwitchSetActive(flag,x);C(flag&&notified==1);
    x.words[0]=2;OnPaw2018SkinColor1Changed(flag,x);C(!flag);x.words[0]=1;OnPaw2018SkinColor2Changed(flag,x);C(flag);
    SetHasAccountSecured(flag,x);C(flag&&x.type==9);
    std::uint32_t result=0;OnReceivedZodiacMode(result,x);C(result==1);OnMagicCompassTrackingItemIDChanged(result,x);C(result==1);
    x.ClearConnections();VariantModel copy(x);C(copy.type==x.type&&copy.words==x.words&&!copy.changed);
    copy.words[3]=77;x.words[3]=88;copy.Set(x);C(copy.words[3]==77);
    notified=0;*copy.GetSigOnChanged()=[&](VariantModel&){++notified;};copy.Set(x);C(notified==2);
    VariantModel unset;copy.Set(unset);C(copy.type==9&&notified==3);
    copy.words[0]=0xffffffffu;copy+=x;C(copy.words[0]==0&&notified==4);
    VariantModel str(std::string("ab"));str+=str;C(str.text=="abab");
    *copy.GetSigOnChanged()=[&](VariantModel& q){++notified;q.ClearConnections();};copy.Set(x);C(notified==5&&!copy.changed);
    // A newly allocated, empty signal is callable as a no-op.
    unset.GetSigOnChanged();unset.Set(std::string("valid"));C(unset.text=="valid");
    std::string order;OnSendIAPConfirmation(x,[&](auto id){C(id==1);order+="k";},[&]{order+="s";});C(order=="ks");
    std::map<std::string,std::uint32_t> c;IncrementFunctionPacketCounter(c,"a");C(c["a"]==1);c["a"]=0xffffffffu;IncrementFunctionPacketCounter(c,"a");C(c["a"]==0);
    SetupWeatherMascot(0,[](int id,auto& i){C(id==6280&&i==0);return 7u;},[]{C(false);return std::optional<std::uint32_t>{};},[](auto,auto,auto,auto){C(false);});
    SetupWeatherMascot(2,[](int id,auto& i){C(id==6280&&i==0);return 7u;},[]{return std::optional<std::uint32_t>{0xfffe0003u};},[](auto m,auto t,int x,int y){C(m==2&&t==7&&x==3&&y==-2);});
    std::cout<<"Native batch 9 fixtures passed\n";
}
