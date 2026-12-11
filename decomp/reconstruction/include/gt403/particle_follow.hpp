#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ParticleFollowModel {
using U=std::uint64_t;
using Input=std::array<U,12>;
using Result=std::array<U,10>;
// Explicit successful allocation of fresh capture storage. Pointer values
// are relative to the same loaded image, not callable host function pointers.
inline Result Evaluate(U kind,const Input& x){
    constexpr std::array<U,3> manager={0xfbac88,0xfbad9c,0xfbaeb8};
    constexpr std::array<U,3> invoker={0xfbac2c,0xfbad50,0xfbae54};
    if(kind>=3||x[1]>0xffffffffu||x[2]>255||!x[0]||x[0]%16)throw std::invalid_argument("bounded capture");
    U flags=x[2]?0xffffffff00000000ULL:0x100000000ULL;
    Result r={x[0],x[8],x[7]+manager[kind],x[7]+invoker[kind],flags|x[1],x[3],x[4],x[5],kind==0?x[6]:x[9],kind==0?40u:32u};
    return r;
}
}
