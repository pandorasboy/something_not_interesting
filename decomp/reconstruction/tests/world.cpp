#include "gt403/world.hpp"
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>
using namespace gt403;
#define CHECK(e) do{if(!(e)){std::cerr<<__LINE__<<": " #e <<'\n';std::exit(1);}}while(false)
int main(){
    TileFields t;
    t.foreground=226;CHECK(IsJammer(t)&&!IsPunchJammer(t));
    t.foreground=1276;CHECK(IsPunchJammer(t));
    t.foreground=1278;CHECK(IsZombieJammer(t));
    t.foreground=3616;CHECK(IsConsumableJammer(t));
    t.foreground=7202;CHECK(IsLightningCloud(t));
    t.foreground=6282;CHECK(IsArchitectMachine(t));
    t.foreground=6156;CHECK(IsDimensionBlock(t));
    t.foreground=4758;CHECK(IsDropJammer(t));
    t.field_14=2;CHECK(!IsAlwaysCollidable(t));t.field_14=1;CHECK(IsAlwaysCollidable(t));
    TileExtraFields e;e.access_ids={0,3,-120,-130};
    CHECK(GetIDOfPersonWithAccessToLock(e,2)==-120&&GetNegativeIDOfAccess(e)==2);
    ChangeLockAccessID(e,2,2);CHECK(GetNegativeIDOfAccess(e)==3);
    ZeroPersonAccessID(e,3);CHECK(GetNegativeIDOfAccess(e)==-1);
    e.access_ids.clear();CHECK(GetNegativeIDOfAccess(e)==-1);
    int finalized=0;
    const auto finalize=[&](TileExtraFields& a,std::uint32_t p){CHECK(p==0);++finalized;a.growth_2c+=2;a.food_78_0=7;a.water_78_4=8;};
    CHECK(GetGrowth(e,finalize)==2&&finalized==1);
    SetGrowth(e,9,finalize);CHECK(e.growth_2c==9&&finalized==2);
    CHECK(GetTamagotchiFood(e,finalize)==0&&GetTamagotchiWater(e,finalize)==0&&finalized==2);
    e.type_08=31;
    CHECK(GetTamagotchiFood(e,finalize)==7&&GetTamagotchiWater(e,finalize)==8&&finalized==4);
    SetTimerToNow(e,[]{return 123u;});CHECK(e.timer_28==123);
    CHECK(NeedToStoreCharFlags(5712,4)&&NeedToStoreCharFlags(10044,5));
    CHECK(!NeedToStoreCharFlags(5712,3)&&!NeedToStoreCharFlags(5713,4));

    MapFields m{5,3,1000,1000+15*152};
    CHECK(GetTileSafe(m,4,2)==1000+14*152&&GetTileSafe(m,5,0)==0&&GetTileSafe(m,-1,0)==0);
    CHECK(GetTileSafe(m,0,3)==0&&GetTileSafe(m,0,-1)==0);
    CHECK(GetTileByMapIndexSafe(m,14)==1000+14*152&&GetTileByMapIndexSafe(m,15)==m.end_20);
    CHECK(GetTileByMapIndexSafe(m,16)==0&&GetTileByMapIndexSafe(m,-1)==0);
    CHECK(GetMiddleTile(m)==1000+7*152);
    auto a=GetRandomTileOnRow(m,1,[&](int w){CHECK(w==5);m.width=6;m.begin_18=2000;return 2;});
    CHECK(a==2000+8*152);m.width=5;m.begin_18=1000;
    TileFields from{},to{};from.x=1;from.y=2;to.x=4;to.y=6;
    CHECK(CalcDistanceAStar(from,to)==11);
    t.x=2;t.y=1;
    CHECK(CanTreeGrowHere(m,t,[](auto address){CHECK(address==1000+12*152);return true;}));
    t.y=2;CHECK(!CanTreeGrowHere(m,t,[](auto){CHECK(false);return true;}));
    int calls=0;
    ChooseVisual(m,-1,0,[&](auto address){CHECK(address==0);++calls;});
    ChooseVisual(m,1,1,[&](auto address){CHECK(address==1000+6*152);++calls;});
    CHECK(calls==2);
    IntVec2 start{},end{};
    CalculateXYByArea(m,1,start,end);CHECK(start.x==0&&start.y==0&&end.x==5&&end.y==1);
    CalculateXYByArea(m,2,start,end);CHECK(start.y==1&&end.y==2);
    CalculateXYByArea(m,0,start,end);CHECK(start.y==0&&end.y==2);
    CHECK(Vec2ElementAddress<1>(100,5)==105&&Vec2ElementAddress<2>(100,5)==110&&Vec2ElementAddress<4>(100,5)==120);
    CHECK(Vec2ElementAddress<4>(0,0xffffffffu)==0x3fffffffcULL);

    WorldFlags f;CHECK(AnzuWeatherActive(f)&&!UserMusicIsEnabled(f)&&MusicBlockRenderingIsEnabled(f));
    f.field_e0=4;CHECK(AnzuWeatherActive(f));f.field_e0=5;CHECK(!AnzuWeatherActive(f));
    f.lock_present=true;f.extra_present=true;f.extra_flags_09=0x10;
    CHECK(!UserMusicIsEnabled(f)&&MusicBlockRenderingIsEnabled(f));
    f.extra_flags_09=0x20;CHECK(UserMusicIsEnabled(f)&&!MusicBlockRenderingIsEnabled(f));
    int rendered=0;
    RenderMusicBlockOverlay(f,7,0,[&](int){++rendered;});CHECK(rendered==0);
    RenderMusicBlockOverlay(f,7,1,[&](int i){CHECK(i==7);++rendered;});CHECK(rendered==1);
    RenderMusicBlockOverlay(f,-1,1,[&](int){++rendered;});CHECK(rendered==1);
    f.extra_present=false;CHECK(MusicBlockRenderingIsEnabled(f));
    CheckGuildBackground(40,[&](int){CHECK(false);});
    CheckGuildBackground(41,[&](int v){CHECK(v==41);++rendered;});CHECK(rendered==2);
    CHECK(IsDisguised(7,{0,7,8})&&!IsDisguised(0,{0,7})&&!IsDisguised(9,{0,7}));
    HumanMusicSource s;AddHumanMusicSource(s,1,2,3,[&]{CHECK(s.x==1&&s.y==2&&s.id==3);return 0xffffffffu;});
    CHECK(s.until_tick==1499);
    std::string order;
    InitWeather([&]{order+="c";},[&]{order+="w";return 9;},[&](int v){CHECK(v==9);order+="f";});
    CHECK(order=="cwf");
    bool flag=false;order.clear();
    UpdateShowRegionInfo(flag,[&]{CHECK(!flag);order+="e";},[&]{CHECK(!flag);order+="c";},[&]{CHECK(!flag);order+="s";});
    CHECK(flag&&order=="ecs");
    BaseAppFields app{12,34,1000};
    CHECK(GetTickTimingSystem(app,0)==12&&GetTickTimingSystem(app,1)==34&&GetTickTimingSystem(app,-1)==34);
    CHECK(GetTouch(app,12)==1000+11*48&&GetTouch(app,-1)==952);
    CHECK(!IsTradeMenuActive(0)&&IsTradeMenuActive(1));
    CHECK(GetQuickToolInSlot({-1,2},0)==-1);
    OnForceTradeEnd(0,[](auto){CHECK(false);});
    OnForceTradeEnd(7,[](auto ptr){CHECK(ptr==7);});
    OnClearNPCMessage(1000,[](auto ptr){CHECK(ptr==1000+0x1c0);});
    OnClearAllTutorialArrows(1000,[](auto ptr){CHECK(ptr==1000+0x1f0);});
    calls=0;
    OnResetInventoryPosRequest([&]{++calls;});OnFailedToEnterWorld([&]{++calls;});
    OnDisableIAPScreen([&]{++calls;});OnProgressUIPlayAnim([&]{++calls;});CHECK(calls==4);
    SetBGWithWorldPointer(1,2,0,[](auto,auto,auto){CHECK(false);});
    SetBGWithWorldPointer(1,2,3,[](auto x,auto y,auto w){CHECK(x==1&&y==2&&w==3);});
    SetWithWorldPointer(1,2,3,true,[](auto x,auto y,auto w,auto b){CHECK(x==1&&y==2&&w==3&&b);});
    CHECK(VariantNotEqual([]{return 0u;})&&!VariantNotEqual([]{return 1u;})&&VariantNotEqual([]{return 2u;}));
    std::cout<<"World, tile, app and callback fixtures passed\n";
}
