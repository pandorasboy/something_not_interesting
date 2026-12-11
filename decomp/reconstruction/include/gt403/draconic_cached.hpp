#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::DraconicCachedModel {
using U=std::uint64_t;using W=std::uint32_t;
using Input=std::array<U,19>;
using Result=std::array<U,4>;
// Contract: one uniquely matching existing key in the selected bucket;
// no insertion, rehash, allocation or destructor call.
inline U GetState(W key,U buckets,W k0,W k1,U n0,U n1){
    if(!buckets||!n0||!n1||n0==n1||k0==k1)throw std::invalid_argument("invalid bucket");
    auto bucket=[&](W k){return U(k<0x80000000u?std::int64_t(k):std::int64_t(k)-0x100000000LL)%buckets;};
    if(bucket(k0)!=bucket(key)||bucket(k1)!=bucket(key))throw std::invalid_argument("wrong bucket");
    if(key==k0)return n0+16;
    if(key==k1)return n1+16;
    throw std::invalid_argument("uncached key");
}
inline Result Evaluate(U kind,const Input& x){
    Result r={x[5],x[6],x[4],0};
    if(kind==0&&!x[8])return r;
    U p=GetState(x[9],x[10],x[11],x[12],x[13],x[14]);
    if(kind==1){r[3]=p;return r;}
    if(x[1]&1){if(!r[2])r[2]=x[2];if(r[2]&&r[2]<0x80000000u)r[0]=RendererStateModel::Frame(x[0],x[7],r[2]);}
    if(x[1]&32)r[1]=RendererStateModel::Frame(x[0],x[7],x[3]);
    if(x[0]!=(p==x[13]+16?x[15]:x[16]))throw std::invalid_argument("animation transition outside domain");
    return r;
}
}
