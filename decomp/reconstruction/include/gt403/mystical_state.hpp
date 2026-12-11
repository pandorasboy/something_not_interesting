#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::MysticalStateModel {
using U=std::uint64_t;using W=std::uint32_t;
using Input=std::array<U,15>;using Result=std::array<U,8>;
// Domain: a concrete initialized State object with exact public zero-offset
// AvROState base, pointer-identical RTTI names, and existing hash-map key.
inline Result Evaluate(U kind,const Input& x){
    Result r={0,x[4],x[5],x[6],x[7],x[8],x[9],x[10]};
    if(kind==0){
        // __si_class_type_info::__do_dyncast matched destination.
        r[1]=x[0];r[2]=x[1];r[4]=x[2]==0?6:x[2]==0xfffffffffffffffeULL?1:x[2]==0xffffffffffffffffULL?x[7]:1;
        return r;
    }
    if(kind==1){r[0]=x[0];return r;}
    if(kind!=2||!x[11]||x[13]>=2)throw std::invalid_argument("existing key");
    // Signed integer hash modulo bucket count, with matching key at one of
    // two already initialized nodes. No insertion or reference release.
    const auto hash=[&](U k){const auto w=W(k);return (w<0x80000000u?U(w):U(w)|0xffffffff00000000ULL)%x[11];};
    if(hash(x[12])!=hash(x[14]))throw std::invalid_argument("different bucket");
    r[1]=x[0];r[2]=x[3];
    if(x[3])r[6]=W(x[9])+1u;
    return r;
}
}
