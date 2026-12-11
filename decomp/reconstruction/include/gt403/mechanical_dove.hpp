#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::MechanicalDoveModel {
using U=std::uint64_t;using W=std::uint32_t;
using GameStateModel::from_bits;
using Input=std::array<U,32>;using Result=std::array<U,16>;
// The allocator supplies a fresh 32-byte block; the previous non-null
// begin pointer is relinquished exactly once. No allocator implementation.
inline Result UpdateConditional(const Input& x){
    Result r{};
    const W tick=x[0],flags=x[1],count=x[2],n2=x[3],divisor=x[7];
    r[0]=x[5];r[1]=x[6];r[2]=x[4];
    if(flags&1){if(!r[2])r[2]=count;if(r[2]&&r[2]<0x80000000u)r[0]=RendererStateModel::Frame(tick,divisor,r[2]);}
    if(flags&32)r[1]=RendererStateModel::Frame(tick,divisor,n2);
    if(!x[11]||x[11]%16||x[11]==x[9])throw std::invalid_argument("fresh allocation");
    r[3]=x[11];r[4]=x[11]+32;r[5]=x[11]+32;
    for(unsigned i=0;i<8;++i)r[6+i]=x[16+(x[8]?0:8)+i];
    r[0]=x[8]?RendererStateModel::Frame(tick,divisor,4):W(std::int32_t(from_bits(W(x[12]))));
    r[14]=32;r[15]=x[9];return r;
}
}
