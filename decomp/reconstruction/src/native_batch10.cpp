#include "gt403/native_batch10.hpp"
#include <cmath>
#include <limits>
#include <stdexcept>
namespace gt403 {
namespace {
Vec2 plus(Vec2 a,float x,float y){return {a.x+x,a.y+y};}
int step_count(float x) {
    // FCVTZS Wd,Sn: NaN to zero; saturation outside signed range.
    if(std::isnan(x))return 0;
    if(x>=2147483648.f)return std::numeric_limits<int>::max();
    if(x<=-2147483648.f)return std::numeric_limits<int>::min();
    return static_cast<int>(x);
}
void send(const GlobalOSQueue& q,std::uint32_t type,std::optional<float> value){
    const OSMessageModel message{type,value,{},{},{}};
    AddOSMessage(q(),message);
}
}
bool LOSRay(RayBridge& b,Vec2 start,Vec2 end){
    const int steps=step_count(b.distance(start,end)*0.0625f);
    auto previous=b.tile_at(b.world()+0x78,start);
    if(steps<1)return true;
    const Vec2 increment{(end.x-start.x)/static_cast<float>(steps),(end.y-start.y)/static_cast<float>(steps)};
    for(int i=0;i<steps;++i){
        auto tile=b.tile_at(b.world()+0x78,start);
        if(!tile)return false;
        if(tile!=previous){
            const bool blocked=b.collidable(tile,0,b.world(),true);
            previous=tile;
            if(blocked)return false;
        }
        start={increment.x+start.x,increment.y+start.y};
    }
    return true;
}
bool TileLineOfSight(SightBridge& b,std::uint64_t from,std::uint64_t to,float maximum,float& out){
    Vec2 start=b.tile_position(from);
    const Vec2 end=b.tile_position(to);
    out=b.distance(start,end);
    if(!(out<=maximum))return false;
    start=plus(start,1.f,1.f);
    return b.ray(start,end)
        ||b.ray(plus(start,30.f,0.f),plus(end,32.f,0.f))
        ||b.ray(plus(start,30.f,30.f),plus(end,32.f,32.f))
        ||b.ray(plus(start,0.f,30.f),plus(end,0.f,32.f));
}
bool InLineOfSight(SightBridge& b,std::uint64_t tile,float& out){
    if(!b.local_player())return false;
    Vec2 start=b.light_position(b.local_player());
    const Vec2 end=b.tile_position(tile);
    out=b.distance(start,end);
    if(!(out<=b.sight_range()))return false;
    start=plus(start,1.f,1.f);
    const FloatRect a=b.collision_rect(b.local_player());
    const FloatRect z=b.collision_rect(b.local_player());
    if(b.ray(start,end))return true;
    const float w=(a.right-a.left)+(-2.f);
    if(b.ray(plus(start,w,0.f),plus(end,32.f,0.f)))return true;
    const float height=(z.bottom-z.top)+(-2.f);
    return b.ray(plus(start,w,height),plus(end,32.f,32.f))
        ||b.ray(plus(start,0.f,height),plus(end,0.f,32.f));
}
Vec2 PickRandomSpotOutsideMap(int width,int height,float margin,const std::function<int(int)>& random,const std::function<float(float,float)>& range){
    const int side=random(4);
    switch(side){
        case 0:return {range(0.f,static_cast<float>(width)*32.f),-margin};
        case 1:return {range(0.f,static_cast<float>(width)*32.f),static_cast<float>(height)*32.f+margin};
        case 2:return {-margin,range(0.f,static_cast<float>(height)*32.f)};
        case 3:return {static_cast<float>(width)*32.f+margin,range(0.f,static_cast<float>(height)*32.f)};
        default:return {0.f,0.f};
    }
}
void DrawWorldBackground(RendererState& s,Vec2 field_c0,BackgroundBridge& b){
    if(!s.observer_e8)return;
    b.prepare(s.observer_e8,field_c0);
    const auto draw=b.capture_draw(s.observer_e8);
    const Vec2 position=b.camera_position();
    const float value=b.app_value_fa8();
    draw(position,value);
}
void AddOSMessage(OSMessageQueue& q,const OSMessageModel& m){q.push_back(m);}
void KillOSMessagesByType(OSMessageQueue& q,std::uint32_t type){
    OSMessageQueue filtered;
    for(const auto& message:q)if(message.type!=type)filtered.push_back(message);
    q=filtered;
}
void SetVideoMode(const GlobalOSQueue& q){send(q,7,std::nullopt);}
void SetFPSLimit(const GlobalOSQueue& q,float value){if(value>=0.f)send(q,4,value);}
void SetAccelerometerUpdateHz(const GlobalOSQueue& q,float value){send(q,5,value);}
void SetAllowScreenDimming(const GlobalOSQueue& q,bool allow){send(q,21,allow?1.f:0.f);}
}
