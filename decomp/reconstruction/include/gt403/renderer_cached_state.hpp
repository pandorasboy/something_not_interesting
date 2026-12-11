#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cmath>
#include <cstdint>
#include <stdexcept>
namespace gt403::RendererCachedStateModel {
using U=std::uint64_t;using W=std::uint32_t;
using GameStateModel::from_bits;
using Input=std::array<U,45>;
using Result=std::array<U,18>;
// Explicit bounded initialized views, not a recovered object ABI.
inline void ComidaCrusherUpdate(Result& r,const Input& x){
    if(x[9]!=4)r[3]=0;
    if(x[17]==1||(x[18]==0xed&&x[4])){
        if(r[0]>=x[4]||r[0]>=8)throw std::invalid_argument("frame range");
        r[10+r[0]]=x[19]+(x[17]!=1&&x[9]==4);
    }
}
inline void SeafoamScarfUpdate(Result& r,const Input& x){
    if(from_bits(W(x[15]))==0&&from_bits(W(x[16]))==0){r[4]=11;r[5]=10;return;}
    const U i=(x[0]/200)%4;
    r[4]=x[34+2*i];r[5]=x[35+2*i];
}
inline void ShadowCrownUpdate(Result& r,const Input& x,W tick){
    if(r[8]==tick)return;
    r[7]=r[6]==x[9]?W(r[7]+x[23]):0;
    r[6]=x[9];r[8]=tick;
}
inline void ZombieHorseUpdate(Result& r,const Input& x,W tick){
    if(r[8]==tick)return;
    const float v=std::fabs(from_bits(W(x[15]))),threshold=from_bits(W(x[24]));
    if(r[6]==1){if(v<threshold)r[6]=r[7]=0;}
    else if(r[6]==0){r[7]=W(r[7]+(x[2]?0:x[23]));if(v>threshold)r[6]=1;}
    r[8]=tick;
}
inline U CachedStateLookup(const Input& x){
    // Two-node initialized chain; keys are exact fixture addresses.
    for(U i=0;i<2;++i)if(x[43+i]==x[42])return i+1;
    throw std::invalid_argument("uncached state");
}
inline Result Evaluate(U kind,const Input& x){
    const W tick=x[2]?x[0]:x[1];
    Result r={x[10],x[11],x[6],x[12],x[13],x[14],x[20],x[21],x[22],0};
    for(unsigned i=0;i<8;++i)r[10+i]=x[26+i];
    if(kind>=4){r[9]=CachedStateLookup(x);return r;}
    if(!x[8]&&(kind==0||kind==2))return r;
    if(x[3]&1){if(!r[2])r[2]=x[4];if(r[2]&&r[2]<0x80000000u)r[0]=RendererStateModel::Frame(tick,x[7],r[2]);}
    if(x[3]&32)r[1]=RendererStateModel::Frame(tick,x[7],x[5]);
    if(!x[8])return r;
    switch(kind){
      case 0:ComidaCrusherUpdate(r,x);break;
      case 1:SeafoamScarfUpdate(r,x);break;
      case 2:ShadowCrownUpdate(r,x,tick);break;
      case 3:ZombieHorseUpdate(r,x,tick);break;
      default:throw std::invalid_argument("model kind");
    }
    return r;
}
}
