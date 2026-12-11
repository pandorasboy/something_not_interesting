#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::RendererVectorsFinalModel {
using U=std::uint64_t;using W=std::uint32_t;
using Input=std::array<U,22>;
using Frames=std::array<U,48>;
using Result=std::array<U,6>;
inline U GetBaseAppInitialized(U pointer){if(!pointer)throw std::invalid_argument("initialization excluded");return pointer;}
inline bool PeacockAllowed(W clothing,W flags1,W flags2){return clothing!=0x178c&&!(flags1&0x10000)&&!(flags2&0x80000);}
inline void PeacockTrailSuppressed(const Input& x){
    if(PeacockAllowed(x[15],x[16],x[17]))throw std::invalid_argument("random emission path excluded");
}
inline void Assign(Frames& dest,const Frames& source,U count,U& size){
    if(count>24)throw std::invalid_argument("capacity");
    for(U i=0;i<2*count;++i)dest[i]=source[i];
    size=count;
}
inline Result Evaluate(U kind,const Input& x,Frames& dest,const Frames& s0,const Frames& s1,const Frames& s2){
    Result r={x[5],x[6],x[4],x[1],x[8],0};
    if(kind==3){r[5]=GetBaseAppInitialized(x[18]);return r;}
    if(kind==4){Assign(dest,s0,x[11],r[4]);return r;}
    if(kind==1){PeacockTrailSuppressed(x);return r;}
    auto base=[&]{
        if(r[3]&1){if(!r[2])r[2]=r[4];if(r[2]&&r[2]<0x80000000u)r[0]=RendererStateModel::Frame(x[0],x[7],r[2]);}
        if(r[3]&32)r[1]=RendererStateModel::Frame(x[0],x[7],x[2]);
    };
    if(kind==0){base();if(x[9]){Assign(dest,x[10]?s1:s0,x[10]?x[12]:x[11],r[4]);PeacockTrailSuppressed(x);}return r;}
    if(kind==2){
        dest[0]=x[13];dest[1]=x[14];r[4]=1;r[0]=0;r[3]&=~1ULL;
        if((x[19]&~1ULL)==6){Assign(dest,s2,x[20],r[4]);r[3]|=1;}
        base();return r;
    }
    throw std::invalid_argument("kind");
}
}
