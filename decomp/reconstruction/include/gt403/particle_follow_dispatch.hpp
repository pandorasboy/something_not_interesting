#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ParticleFollowDispatchModel {
using U=std::uint64_t;using W=std::uint32_t;
using Vars=std::array<W,36>;
using Capture=std::array<W,10>;
using Handle=std::array<W,3>;
inline bool Apply(Vars& v,const Capture& c,W kind){
 if(kind>2)throw std::invalid_argument("concrete capture");
 if(kind==2&&v[0x88/4]&&v[0x88/4]!=c[0])return false;
 v[0x88/4]=c[0];v[0x54/4]=c[2];v[0x58/4]=c[3];
 for(unsigned i=0;i<4;++i)v[i]=c[i+4];
 if(c[1]==1)v[4]=0x3f800000u;
 else if(c[1]==0xffffffffu)v[4]=0xbf800000u;
 else throw std::invalid_argument("constructor sign");
 if(kind==0){v[0x4c/4]=c[8];v[0x50/4]=c[9];}
 return true;
}
inline bool Dispatch(Vars& v,const Capture& c,const Handle& h,W type,W id,W kind){
 if(h[0]>=32||type!=h[2]||id!=h[1])return false;
 Apply(v,c,kind);return true;
}
}
