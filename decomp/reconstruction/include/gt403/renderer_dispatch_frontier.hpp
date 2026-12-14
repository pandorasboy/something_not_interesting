#pragma once
#include <array>
#include <cstdint>
#include <vector>
namespace gt403::RendererDispatchFrontier {
using U=std::uint64_t;
using Bytes=std::vector<U>;
using Event=std::array<U,3>;
struct EndResult{Bytes object;std::vector<Event> events;};
inline void Put(Bytes& b,unsigned off,U v){for(unsigned i=0;i<8;++i)b.at(off+i)=(v>>(8*i))&255;}
inline EndResult End(bool always,U obj,U avatar,U target,Bytes initial){
    if(always||avatar){Put(initial,24,avatar);return {initial,{{target,obj,avatar}}};}
    return {initial,{}};
}
inline Bytes Factory(U fresh,U point){
    Bytes out(16);Put(out,0,fresh);Put(out,8,point);
    out.push_back(8);out.push_back(fresh);return out;
}
}
