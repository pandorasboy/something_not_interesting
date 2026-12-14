#pragma once
#include <array>
#include <cstdint>
#include <cstring>
namespace gt403::RenderTimingModel {
using U=std::uint32_t;
using Result=std::array<U,5>;
inline float value(U bits){float f;std::memcpy(&f,&bits,4);return f;}
inline U bits(float f){U n;std::memcpy(&n,&f,4);return n;}
inline Result Scale(U x,U oldx,U oldy,U speed,U delta){
    if(value(oldx)==value(x)&&value(oldy)==value(x))return {oldx,oldy,speed,0,0};
    std::int32_t signed_delta;std::memcpy(&signed_delta,&delta,4);
    float s=static_cast<float>(signed_delta)/1000.0f;
    return {x,x,bits(s+s),1,0};
}
inline Result Glow(bool present,U initialized,U active,U old,U threshold,U flags,U timing,U t0,U t1){
    U clocks=0,tick=timing?t0:t1;
    if(present){
        if(!initialized){old=tick;initialized=1;++clocks;}
        active=(flags&0x10000)==0;
        // TBNZ #0x10 tests bit index 16.
        if(!(flags&0x10000)){
            ++clocks;
            float elapsed=static_cast<float>(static_cast<U>(tick-old))/1000.0f;
            if(elapsed>value(threshold)){old=tick;++clocks;}
        }
    }
    return {old,initialized,active,clocks*2,clocks};
}
}
