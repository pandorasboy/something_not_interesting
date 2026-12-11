#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cstring>
#include <cstdint>
#include <stdexcept>
namespace gt403::RendererMathModel {
using U=std::uint64_t;using W=std::uint32_t;
using GameStateModel::from_bits;using GameStateModel::to_bits;
using Input=std::array<U,40>;using Result=std::array<U,16>;
inline double Double(U x){double d;std::memcpy(&d,&x,8);return d;}
inline U Bits(double d){U x;std::memcpy(&x,&d,8);return x;}
inline std::int64_t Signed(W x){return x<0x80000000u?std::int64_t(x):std::int64_t(x)-0x100000000LL;}
inline U PulseArg(W tick,W shift,W period,U pi){
    if(!period||period>=0x80000000u)throw std::invalid_argument("period");
    W remainder=W(tick+shift)%period;
    float phase=float(Signed(remainder))/float(Signed(period));
    double p=double(phase)*Double(pi);
    return Bits(p+p);
}
inline void Matrix(Result& r,const Input& x,float px,float py,float sx,float sy,float angle){
    const float rad=(angle*from_bits(W(x[13])))/from_bits(W(x[14]));
    r[5]=to_bits(rad);
    const float s=from_bits(W(x[17])),c=from_bits(W(x[18]));
    const std::array<W,9> m={to_bits(c*sx),to_bits(-(s*sy)),0,to_bits(s*sx),to_bits(c*sy),0,to_bits(px),to_bits(py),0x3f800000};
    for(unsigned i=0;i<9;++i)r[6+i]=m[i];
}
inline Result Evaluate(U kind,const Input& x){
    Result r{};r[0]=x[5];r[1]=x[6];r[2]=x[4];r[15]=x[28];
    for(unsigned i=0;i<9;++i)r[6+i]=x[30+i];
    if(kind==0){r[4]=PulseArg(x[39],x[10],x[11],x[15]);r[3]=to_bits(float(Double(x[16])));return r;}
    if(kind==2){Matrix(r,x,from_bits(W(x[21])),from_bits(W(x[22])),from_bits(W(x[19])),from_bits(W(x[20])),from_bits(W(x[12])));return r;}
    if(x[1]&1){if(!r[2])r[2]=x[2];if(r[2]&&r[2]<0x80000000u)r[0]=RendererStateModel::Frame(x[0],x[7],r[2]);}
    if(x[1]&32)r[1]=RendererStateModel::Frame(x[0],x[7],x[3]);
    if(kind==1){
        W n=x[9]==2?2:x[2];if(!n)return r;
        W period=W(x[7])*n-1;r[4]=PulseArg(x[39],x[10],period,x[15]);
        float pulse=float(Double(x[16]));
        W frame=W(std::int32_t((pulse*0.5f+0.5f)*float(Signed(n))));
        r[0]=frame-(frame==r[2]);return r;
    }
    if(kind!=3)throw std::invalid_argument("kind");
    if(x[8]){
        const float px=from_bits(W(x[25]))*from_bits(W(x[21]))+from_bits(W(x[23]));
        const float py=from_bits(W(x[26]))*from_bits(W(x[22]))+from_bits(W(x[24]));
        Matrix(r,x,px,py,1.f,1.f,0.f);
        const float elapsed=float(Signed(W(x[27])))/from_bits(W(x[29]));
        const float v=from_bits(W(x[28]))+elapsed;r[15]=v>2.5f?0:to_bits(v);
    }
    return r;
}
}
