#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <stdexcept>
namespace gt403::GameRenderStateModel {
using U=std::uint64_t;
constexpr U Pool=0xa00100,Stride=0x288;
struct State {std::array<std::uint8_t,0x420> object{};std::array<std::uint8_t,Stride*4> pool{};std::array<std::uint8_t,8> guard{};};
template<class B> inline U Get(const B& b,U off,U size){U v=0;for(U i=0;i<size;++i)v|=U(b.at(off+i))<<(8*i);return v;}
inline float Float(const State& s,U off){auto v=static_cast<std::uint32_t>(Get(s.object,off,4));float f;std::memcpy(&f,&v,4);return f;}
inline void Set(State& s,U off,float f){std::uint32_t v;std::memcpy(&v,&f,4);for(U i=0;i<4;++i)s.object.at(off+i)=static_cast<std::uint8_t>(v>>(8*i));}
inline U GetParticles(const State& s){
    if(!(s.guard[0]&1)||Get(s.object,0x18,8)!=Pool)throw std::invalid_argument("initialized pool");
    const auto index=Get(s.object,0x20,4);
    if(index>=4)throw std::invalid_argument("index");
    return Pool+Stride*index+24;
}
inline U AreParticlesActive(const State& s){return Get(s.pool,GetParticles(s)-Pool+4,1);}
inline U AreParticlesOn(const State& s){return AreParticlesActive(s)&&Get(s.pool,GetParticles(s)-Pool+0x70,4)==Get(s.object,0x9c,4);}
inline void PositionLimitCheck(State& s){
    constexpr std::array<U,2> flags{0x3fc,0x408}, lows{0x400,0x40c}, highs{0x404,0x410};
    for(U i=0;i<2;++i)if(s.object.at(flags[i])){
        U off=0x10+4*i;float x=Float(s,off),lo=Float(s,lows[i]),hi=Float(s,highs[i]);
        if(!std::isfinite(x)||!std::isfinite(lo)||!std::isfinite(hi)||lo>hi)throw std::invalid_argument("finite ordered bounds");
        Set(s,off,x<lo?lo:x>hi?hi:x);
    }
}
inline U Execute(State& s,U kind){switch(kind){case 0:return GetParticles(s);case 1:return AreParticlesActive(s);case 2:return AreParticlesOn(s);case 3:PositionLimitCheck(s);return 0;default:throw std::invalid_argument("kind");}}
}
