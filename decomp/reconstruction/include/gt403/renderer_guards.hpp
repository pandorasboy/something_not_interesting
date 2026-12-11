#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::RendererGuardsModel {
using W=std::uint32_t;using U=std::uint64_t;
using GameStateModel::from_bits;using GameStateModel::to_bits;
using Input=std::array<U,29>;using Result=std::array<U,5>;
inline std::int64_t Signed(W x){return x<0x80000000u?std::int64_t(x):std::int64_t(x)-0x100000000LL;}
// The initialized signed-key tree has root index 1 and optional children.
// Non-null matching logic is deliberately outside the hood guard contract.
inline U Lookup(const Input& x){
    U node=x[20],candidate=0;
    while(node){
        const auto i=node-1;
        if(i>=3)throw std::invalid_argument("tree node");
        if(Signed(W(x[21+i]))<Signed(W(x[19])))node=node==1?3:0;
        else {candidate=node;node=node==1?2:0;}
    }
    return candidate&&W(x[20+candidate])==W(x[19])?x[23+candidate]:0;
}
inline Result AnimatedHoodGuard(const Input& x){
    if(x[2]>=3&&x[8]&&Lookup(x))throw std::invalid_argument("dynamic cast excluded");
    return {x[5],x[6],x[4],x[17],x[18]};
}
inline Result OnKillShoesUpdate(const Input& x){
    Result r={x[5],x[6],x[4],x[17],x[18]};
    if(x[1]&1){if(!r[2])r[2]=x[2];if(r[2]&&r[2]<0x80000000u)r[0]=RendererStateModel::Frame(x[0],x[7],r[2]);}
    if(x[1]&32)r[1]=RendererStateModel::Frame(x[0],x[7],x[3]);
    if(!x[8]||!x[9])return r;
    if(x[10]&&x[11]==0xc6&&(x[12]!=6||x[13]!=x[14]))throw std::invalid_argument("virtual reset excluded");
    r[3]=to_bits(from_bits(W(x[15]))+from_bits(W(x[27])));
    r[4]=to_bits(from_bits(W(x[16]))+from_bits(W(x[28])));
    return r;
}
inline Result Evaluate(U kind,const Input& x){if(kind==0)return AnimatedHoodGuard(x);if(kind==1)return OnKillShoesUpdate(x);throw std::invalid_argument("kind");}
}
