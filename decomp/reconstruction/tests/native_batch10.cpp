#include "gt403/native_batch10.hpp"
#include <cstdlib>
#include <iostream>
#include <limits>
#include <vector>
#include <utility>
using namespace gt403;
#define CHECK(x) do { if(!(x)){std::cerr<<"line "<<__LINE__<<": "<<#x<<"\n";std::exit(1);} } while(0)
struct Ray:RayBridge{
    float d=48.f; bool blocked=false;
    std::vector<std::uint64_t> tiles{1,1,2,2};std::vector<Vec2> points;int calls=0;
    float distance(Vec2,Vec2)override{return d;}
    std::uint64_t world()override{return 100;}
    std::uint64_t tile_at(std::uint64_t m,Vec2 p)override{CHECK(m==220);points.push_back(p);return tiles.at(points.size()-1);}
    bool collidable(std::uint64_t t,int mode,std::uint64_t w,bool flag)override{CHECK(t==2&&mode==0&&w==100&&flag);++calls;return blocked;}
};
struct Sight:SightBridge{
    float d=12,limit=20;std::uint64_t player=9;int local_calls=0,rects=0,success=4;
    std::vector<std::pair<Vec2,Vec2>> rays;
    Vec2 tile_position(std::uint64_t t)override{return {static_cast<float>(t)*32.f,64.f};}
    float distance(Vec2,Vec2)override{return d;}
    bool ray(Vec2 a,Vec2 z)override{rays.emplace_back(a,z);return static_cast<int>(rays.size())==success;}
    std::uint64_t local_player()override{++local_calls;return player;}
    Vec2 light_position(std::uint64_t p)override{CHECK(p==9);return {10,20};}
    float sight_range()override{return limit;}
    FloatRect collision_rect(std::uint64_t p)override{CHECK(p==9);++rects;return rects==1?FloatRect{1,2,21,8}:FloatRect{3,5,4,35};}
};
struct Background:BackgroundBridge {
    RendererState& state;std::vector<int> order;
    explicit Background(RendererState& s):state(s){}
    void prepare(std::uint64_t o,Vec2 p)override{CHECK(o==3&&p.x==1&&p.y==2);order.push_back(1);state.observer_e8=4;}
    std::function<void(Vec2,float)> capture_draw(std::uint64_t o)override{CHECK(o==4);order.push_back(2);return [this](Vec2 p,float f){CHECK(p.x==7&&p.y==8&&f==9);order.push_back(5);};}
    Vec2 camera_position()override{order.push_back(3);return {7,8};}
    float app_value_fa8()override{order.push_back(4);return 9;}
};
int main(){
    Ray r;CHECK(LOSRay(r,{0,0},{48,0}));CHECK(r.points.size()==4&&r.points[0].x==0&&r.points[1].x==0&&r.points[2].x==16&&r.points[3].x==32&&r.calls==1);
    r=Ray{};r.blocked=true;CHECK(!LOSRay(r,{0,0},{48,0}));CHECK(r.points.size()==3);
    r=Ray{};r.d=15;r.tiles={0};CHECK(LOSRay(r,{0,0},{15,0}));CHECK(r.points.size()==1);
    r=Ray{};r.tiles={1,0};CHECK(!LOSRay(r,{0,0},{48,0}));CHECK(r.calls==0);
    Sight s;float out=-1;CHECK(TileLineOfSight(s,1,2,12,out));CHECK(out==12&&s.rays.size()==4);
    CHECK(s.rays[0].first.x==33&&s.rays[0].first.y==65&&s.rays[1].first.x==63&&s.rays[2].second.y==96&&s.rays[3].first.y==95);
    s=Sight{};s.success=1;CHECK(TileLineOfSight(s,1,2,12,out));CHECK(s.rays.size()==1);
    s=Sight{};CHECK(!TileLineOfSight(s,1,2,11,out));CHECK(s.rays.empty()&&out==12);
    s=Sight{};s.d=std::numeric_limits<float>::quiet_NaN();CHECK(!TileLineOfSight(s,1,2,100,out));CHECK(s.rays.empty());
    s=Sight{};CHECK(InLineOfSight(s,2,out));CHECK(s.local_calls==4&&s.rects==2&&s.rays.size()==4);
    CHECK(s.rays[0].first.x==11&&s.rays[1].first.x==29&&s.rays[2].first.y==49&&s.rays[3].first.x==11&&s.rays[3].second.y==96);
    s=Sight{};s.player=0;out=99;CHECK(!InLineOfSight(s,2,out));CHECK(out==99&&s.local_calls==1);
    for(int side=0;side<5;++side){
        int n=0;auto p=PickRandomSpotOutsideMap(10,20,3,[&](int bound){CHECK(bound==4);return side;},[&](float lo,float hi){++n;CHECK(lo==0&&hi==(side<2?320:640));return hi/2;});
        const Vec2 expected[]={{160,-3},{160,643},{-3,320},{323,320},{0,0}};
        CHECK(p.x==expected[side].x&&p.y==expected[side].y&&n==(side<4?1:0));
    }
    RendererState state;Background b(state);DrawWorldBackground(state,{1,2},b);CHECK(b.order.empty());state.observer_e8=3;DrawWorldBackground(state,{1,2},b);CHECK((b.order==std::vector<int>{1,2,3,4,5}));
    OSMessageQueue q;int lookups=0;GlobalOSQueue global=[&]()->OSMessageQueue&{++lookups;return q;};
    SetVideoMode(global);SetFPSLimit(global,-1);SetFPSLimit(global,std::numeric_limits<float>::quiet_NaN());SetFPSLimit(global,0);SetAccelerometerUpdateHz(global,-5);SetAllowScreenDimming(global,true);SetAllowScreenDimming(global,false);
    CHECK(q.size()==5&&lookups==5&&q[0].type==7&&!q[0].value_08&&q[1].type==4&&q[1].value_08==0&&q[2].type==5&&q[2].value_08==-5&&q[3].type==21&&q[3].value_08==1&&q[4].value_08==0);
    OSMessageModel m{4,60,"a","b","c"};AddOSMessage(q,m);m.text_20="changed";CHECK(q.back().text_20=="a");KillOSMessagesByType(q,21);CHECK(q.size()==4&&q[3].text_38=="c");KillOSMessagesByType(q,4);CHECK(q.size()==2&&q[0].type==7&&q[1].type==5);
}
