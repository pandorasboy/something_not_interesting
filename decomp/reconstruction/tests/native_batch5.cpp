#include "gt403/native_batch5.hpp"
#include <iostream>
#include <cstdlib>
#include <limits>
using namespace gt403;
#define C(e) do{if(!(e)){std::cerr<<__LINE__<<": " #e <<'\n';std::exit(1);}}while(false)
int main(){
 C(IsDonationBox(true,12)&&IsMannequin(true,14)&&IsDressup(true,19)&&IsToyBox(true,13)&&IsBulletin(true,7)&&IsAchievementBlock(true,10));
 C(IsTree(true,4)&&IsSolar(true,26)&&IsCrystal(true,20)&&IsProvider(true,9)&&!IsProvider(false,9));
 TileExtraFields t;t.sick_78_c=7;int calls=0;
 auto fin=[&](TileExtraFields& e,std::uint32_t n){++calls;if(n)e.growth_2c+=n/1000;};
 C(GetTamagotchiSick(t,fin)==0&&calls==0);t.type_08=31;C(GetTamagotchiSick(t,fin)==7&&calls==1);
 t.type_08=1;t.growth_2c=4;ModGrowth(t,-5,9,fin);C(t.growth_2c==0);
 t.growth_2c=4;ModGrowth(t,7,9,fin);C(t.growth_2c==9);
 t.type_08=27;t.growth_2c=4;ModGrowth(t,-3,9,fin);C(t.growth_2c==7);
 GivePersonAccessToLockID(t,2);GivePersonAccessToLockID(t,2);GivePersonAccessToLockID(t,-1);C(GetTruePeopleWithAccessToLockCount(t)==2&&t.access_ids.size()==3);
 LockCopyFields src,dst;src.flags_09=12;src.owner_0c=99;src.extra.access_ids={1,-1};src.field_b0=88;dst.extra.access_ids={7};CopyLock(dst,src);
 C(dst.flags_09==12&&dst.owner_0c==99&&dst.field_b0==88&&(dst.extra.access_ids==std::vector<std::int32_t>{7,1,-1}));
 C(GetCurrentWeather(20,0)==38&&GetCurrentWeather(20,1)==40&&GetCurrentWeather(20,2)==0);
 std::uint16_t fg=1,hash=0;SetItemID(fg,65535,hash,3,7);C(fg==7&&hash==9);
 TileFields target,a,b;target.x=2;target.y=2;a.x=1;a.y=2;b.x=3;b.y=2;
 C(FindShortestOpenTileAStar(target,{a,b})==0&&FindShortestOpenTileAStar(target,{})==-1);
 MapFields m{3,2,1000,1000+6*152};std::vector<std::uint64_t> seen;
 PickVisualsAroundTile(m,0,0,[&](auto v){seen.push_back(v);});C((seen==std::vector<std::uint64_t>{0,0,0,0,1000,1456,0,1152,1608}));
 seen.clear();ChooseVisualsForEntireMap(m,[&](auto v){seen.push_back(v);});C((seen==std::vector<std::uint64_t>{1000,1456,1152,1608,1304,1760}));
 calls=0;auto p=GetRandomEmptySpotWorld(m,[&](int a,int b){C(a==0);++calls;return b==3?2:1;},[](auto v){C(v==1760);return false;});C(p.x==64&&p.y==32&&calls==2);
 calls=0;p=GetRandomEmptySpotWorld(m,[&](int,int){++calls;return 0;},[](auto){return true;});C(p.x==0&&p.y==0&&calls==4000);
 seen.clear();RemoveAllTilesFromThisLock(m,[]{return 9;},[](auto v){return (v==1152||v==1760)?9:0;},[&](auto v){seen.push_back(v);});C((seen==std::vector<std::uint64_t>{1152,1760}));
 C(ScanTilesMem(false,[](int& n,bool a,bool b,std::uint16_t c,int d,bool& e){C(n==0&&a&&!b&&c==21&&d==0&&!e);n=93;})==93);
 auto iv=Negate(IntVec2{std::numeric_limits<int>::min(),5});C(iv.x==std::numeric_limits<int>::min()&&iv.y==-5);
 auto v=Negate(Vec2{1,-2});C(v.x==-1&&v.y==2);ScaleInPlace(v,3);C(v.x==-3&&v.y==6);C(Scale(v,2).y==12);
 DoubleVec2 dv{1,2};ScaleInPlace(dv,.5);C(dv.x==.5&&dv.y==1);
 UIntVec2 uv{0xffffffffu,1};AddScalarInPlace(uv,2);C(uv.x==1&&uv.y==3);C(AddScalar(uv,3).y==6);SubScalarInPlace(uv,4);C(uv.x==0xfffffffdu&&uv.y==0xffffffffu);C(SubScalar(uv,1).y==0xfffffffeu);MulScalarInPlace(uv,2);C(uv.y==0xfffffffeu);
 C(GetMaxZoomForThisScreenSize([]{return 8.f;})==4);C(HasGrowpedia(true,0)&&!HasGrowpedia(true,128)&&!HasGrowpedia(false,0));
 int item=7;SetTradeItemSelected(item,1,7,[](auto,auto){C(false);});SetTradeItemSelected(item,1,8,[&](auto p,int i){C(p==1&&i==8&&item==8);});
 C(WasMouseInputHandled(100,164,0,[](auto,auto){C(false);},[](auto p){return p==100;}));
 std::array<std::uint8_t,12> active{};active[0]=1;active[10]=2;active[11]=9;C(GetTotalActiveTouches(active)==3);
 calls=0;ResetTouches([](unsigned i){return i==11;},[&](unsigned i){C(i==11);++calls;},[](unsigned i){C(i==11);return Vec2{1,2};},[&](int t,Vec2 p,int i,int a,int b){C(t==1&&p.y==2&&i==11&&a==0&&b==0);++calls;});C(calls==2);
 bool pending=false;std::string seq;
 auto a0=[&]{seq+="a";};auto b8=[&]{seq+="b";};auto audio=[&]{seq+="m";};auto query=[&]{seq+="q";};
 OnEnterBackground(pending,[]{return 1;},a0,b8,audio,query);C(pending&&seq=="abmq");
 seq.clear();OnEnterBackground(pending,[]{C(false);return 1;},a0,b8,audio,query);C(seq=="mq");
 seq.clear();UpdateBaseApp([&]{seq+="t";},[&]{seq+="r";return 7;},[&](auto id){C(id==7);seq+="u";},[&]{seq+="a";return 8;},[&](auto id){C(id==8);seq+="v";},[&]{seq+="s";});C(seq=="trruaavs");
 C((GetCommandLineParms({"a","b"})==std::vector<std::string>{"a","b"}));
 calls=0;OnRemoveGameLogic([&]{++calls;});SetVariant([&]{++calls;});C(calls==2);
 std::uint32_t type=0,val=9;OnAchievementCompleted(type,val,true,[&]{C(type==9&&val==0);++calls;});C(calls==3);OnAchievementCompleted(type,val,true,[]{C(false);});
 std::uint32_t count=0;calls=0;CountObelisks(count,2,1,[]{return 1000u;},[](auto){return 974;},[](auto p){return p==1000?100u:1u;},[&]{++calls;return 10u;});C(count==1&&calls==3);
 std::cout<<"Native batch 5 fixtures passed\n";
}
