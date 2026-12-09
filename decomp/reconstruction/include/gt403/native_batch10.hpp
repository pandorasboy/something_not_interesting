#pragma once
#include "gt403/renderer.hpp"
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <string>
namespace gt403 {
struct FloatRect { float left,top,right,bottom; };
struct RayBridge {
    virtual ~RayBridge()=default;
    virtual float distance(Vec2,Vec2)=0;
    virtual std::uint64_t world()=0;
    virtual std::uint64_t tile_at(std::uint64_t map,Vec2)=0;
    virtual bool collidable(std::uint64_t tile,int,std::uint64_t world,bool)=0;
};
// Bounded ordinary coordinates and valid world/map handles.
bool LOSRay(RayBridge&,Vec2 start,Vec2 end);
struct SightBridge {
    virtual ~SightBridge()=default;
    virtual Vec2 tile_position(std::uint64_t)=0;
    virtual float distance(Vec2,Vec2)=0;
    virtual bool ray(Vec2,Vec2)=0;
    virtual std::uint64_t local_player()=0;
    virtual Vec2 light_position(std::uint64_t)=0;
    virtual float sight_range()=0;
    virtual FloatRect collision_rect(std::uint64_t)=0;
};
bool TileLineOfSight(SightBridge&,std::uint64_t from,std::uint64_t to,float maximum,float& distance_out);
bool InLineOfSight(SightBridge&,std::uint64_t tile,float& distance_out);
Vec2 PickRandomSpotOutsideMap(int width,int height,float margin,const std::function<int(int)>& random,const std::function<float(float,float)>& range);
struct BackgroundBridge {
    virtual ~BackgroundBridge()=default;
    virtual void prepare(std::uint64_t,Vec2)=0;
    virtual std::function<void(Vec2,float)> capture_draw(std::uint64_t)=0;
    virtual Vec2 camera_position()=0;
    virtual float app_value_fa8()=0;
};
void DrawWorldBackground(RendererState&,Vec2 field_c0,BackgroundBridge&);
// Only observed initialized fields: no claims about native OSMessage layout.
struct OSMessageModel {
    std::uint32_t type;
    std::optional<float> value_08;
    std::string text_20,text_30,text_38;
};
using OSMessageQueue=std::deque<OSMessageModel>;
void AddOSMessage(OSMessageQueue&,const OSMessageModel&);
void KillOSMessagesByType(OSMessageQueue&,std::uint32_t);
using GlobalOSQueue=std::function<OSMessageQueue&()>;
void SetVideoMode(const GlobalOSQueue&);
void SetFPSLimit(const GlobalOSQueue&,float);
void SetAccelerometerUpdateHz(const GlobalOSQueue&,float);
void SetAllowScreenDimming(const GlobalOSQueue&,bool);
}
