#pragma once
#include <cstdint>
#include <cmath>
#include <cstring>

namespace gt403::GameStateModel {
using U=std::uint32_t;
struct Timing { U first,second; bool alternate; U now() const {return alternate?first:second;} };
struct ColorOverride { U expires,color; };
inline ColorOverride SetColorOverride(Timing t,U duration,U color){return {t.now()+duration,color};}
inline U ResetStopDancingTimer(Timing t,U duration){return t.now()+duration;}
struct Dance { U expires,action; };
inline Dance StopDancingIfTimerIsUp(Timing t,Dance d){if(d.expires&&d.expires<t.now())return {0,0};return d;}
struct Audio { U allowed,deadline; };
inline Audio CanPlayAudioAgain(Timing t,U deadline){return deadline<t.now()?Audio{1,t.now()+150}:Audio{0,deadline};}
inline U GetBurritoBronchoChairFrame(Timing t,U count,U divisor){
    const U frame=(divisor?t.now()/divisor:0)%6;
    return frame<count?frame:count-2-frame%count;
}
inline U IsNoArmByBCape(Timing t,U item,U start,U limit){
    return item>=0x2180&&item<=0x2186&&start&&(t.now()-start)>=limit;
}
inline float GetDistanceFromWorldPos(float x,float y,float px,float py){
    const float dx=x-px,dy=y-py;
    return std::sqrt(dx*dx+dy*dy);
}
inline U ItemGoesInFront(U flags){return (flags>>5)&1;}
inline float from_bits(U x){float f;std::memcpy(&f,&x,4);return f;}
inline U to_bits(float x){U u;std::memcpy(&u,&x,4);return u;}
}
