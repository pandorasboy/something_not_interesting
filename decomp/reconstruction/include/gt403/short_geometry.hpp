#pragma once
#include "gt403/matrix_closure.hpp"
#include "gt403/game_state.hpp"
#include <cstdint>
#include <stdexcept>
#include <cmath>
#include <vector>
namespace gt403::ShortGeometryModel {
using U=std::uint64_t;using W=std::uint32_t;using Values=std::vector<U>;
using GameStateModel::from_bits;using GameStateModel::to_bits;
inline std::int64_t Signed32(U x){return x&0x80000000u?std::int64_t(x)-0x100000000LL:std::int64_t(x);}
template<class T> Values Matrix(bool sub,const Values& v){
    using B=std::conditional_t<sizeof(T)==4,W,U>;
    if(v.size()!=25)throw std::invalid_argument("matrix fixture");
    auto decode=[](U x){B b=static_cast<B>(x);T y;std::memcpy(&y,&b,sizeof y);return y;};
    auto encode=[](T x){B b;std::memcpy(&b,&x,sizeof b);return U(b);};
    Values r;
    for(unsigned i=0;i<9;++i){
        const T a=decode(v[i]),b=decode(v[9+(i/3)*4+i%3]);
        r.push_back(encode(sub?a-b:a+b));
    }
    return r;
}
inline Values Evaluate(U k,const Values& v){
    if(k<2)return Matrix<float>(k==1,v);
    if(k<4)return Matrix<double>(k==3,v);
    if(k<=5){
        if(v.size()!=6)throw std::invalid_argument("screen fixture");
        Values r;
        for(unsigned i=0;i<2;++i){
            const float f=from_bits(W(v[i]))*float(v[2+i])/from_bits(W(v[4+i]));
            if(!std::isfinite(f)||std::abs(f)>=16777216.f)throw std::invalid_argument("screen range");
            r.push_back(to_bits(float(std::int32_t(f))));
        }
        return r;
    }
    if(k==6){
        if(v.size()!=7||v[0]>5)throw std::invalid_argument("list fixture");
        for(unsigned i=0;i<v[0];++i)if(v[2+i]==v[1])return {i+1};
        return {0};
    }
    if(k==7){
        if(v.size()!=6)throw std::invalid_argument("fire spot fixture");
        if(!v[0])return {0,0};
        const float x=from_bits(W(v[1])),y=from_bits(W(v[2])),t=from_bits(W(v[3])),
            dx=from_bits(W(v[4])),dy=from_bits(W(v[5]));
        return {to_bits(x+(x>t?-dx:dx)),to_bits(y+dy)};
    }
    if(k==8){
        if(v.size()!=18||v[0]<16||v[1]<16)throw std::invalid_argument("transpose fixture");
        Values r(16);for(unsigned i=0;i<4;++i)for(unsigned j=0;j<4;++j)r[4*j+i]=v[2+4*i+j];
        return r;
    }
    if(k==9){
        if(v.size()<11||v[0]>3||v[1]>3||v.size()!=11+4*v[0]*v[1])throw std::invalid_argument("pixel fixture");
        Values r;
        for(unsigned i=0;i<v[0]*v[1];++i)for(unsigned j=0;j<4;++j){
            if(v[11+4*i+j]>255)throw std::invalid_argument("channel");
            W raw=W(v[11+4*i+j])<<(8*j);if(j==3)raw^=0x80000000u;
            const float value=float(Signed32(raw))+from_bits(W(v[3+j]));
            r.push_back(to_bits(value*from_bits(W(v[7+j]))));
        }
        return r;
    }
    if(k==10){if(v.size()!=1)throw std::invalid_argument("message fixture");return {to_bits(float(Signed32(v[0])))};}
    throw std::invalid_argument("short geometry operation");
}
}
