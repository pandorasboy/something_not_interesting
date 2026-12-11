#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cmath>
#include <cstdint>
#include <stdexcept>
namespace gt403::MysticalUpdateModel {
using U=std::uint64_t;using W=std::uint32_t;
using GameStateModel::from_bits;using GameStateModel::to_bits;
using Input=std::array<U,28>;using Result=std::array<U,12>;
inline std::int64_t Signed(W v){return v<0x80000000u?std::int64_t(v):std::int64_t(v)-0x100000000LL;}
inline std::array<float,2> Hand(const Input& x,float ox,float oy){
    const float sign=x[8]?-1.f:1.f;
    return {from_bits(W(x[9]))+((-7.f*sign)+ox)*from_bits(W(x[11])),
            from_bits(W(x[10]))+(-12.f+oy)*from_bits(W(x[12]))};
}
inline Result Evaluate(U kind,const Input& x){
    Result r={x[5],x[6],x[4],x[17],x[18],x[19],x[23],x[24],x[25],0,x[26],x[27]};
    if(kind==0||kind==1){
        auto h=Hand(x,kind==0?from_bits(W(x[13])):0.f,kind==0?from_bits(W(x[14])):0.f);
        if(kind==1){
            const float dx=from_bits(W(x[15]))-h[0],dy=from_bits(W(x[16]))-h[1];
            const float l=std::sqrt(dx*dx+dy*dy);
            h[0]+=(l==0.f?dx:dx/l)*16.f;h[1]+=(l==0.f?dy:dy/l)*16.f;
        }
        r[7]=to_bits(h[0]);r[8]=to_bits(h[1]);return r;
    }
    if(kind>4)throw std::invalid_argument("kind");
    if(kind==4){
        if(x[1]&1){if(!r[2])r[2]=x[2];if(r[2]&&r[2]<0x80000000u)r[0]=RendererStateModel::Frame(x[0],x[7],r[2]);}
        if(x[1]&32)r[1]=RendererStateModel::Frame(x[0],x[7],x[3]);
    }
    const float step=float(Signed(W(x[20])))/from_bits(W(x[21]));
    if(kind==2||kind==4){
        r[3]=to_bits(from_bits(W(x[17]))+step);
        float v=from_bits(W(x[26])),d=std::fabs(v),max=from_bits(W(x[22]))*from_bits(W(x[23]));
        float a=d<max?d:max;r[10]=to_bits(v+(v<0.f?a:-a));
    }
    if(kind==3||kind==4)r[4]=to_bits(from_bits(W(x[18]))+step);
    r[9]=kind==4?2:1;
    return r;
}
}
