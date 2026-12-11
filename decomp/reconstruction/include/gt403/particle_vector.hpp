#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ParticleVectorModel {
using U=std::uint64_t;using W=std::uint32_t;
using Pair=std::array<U,2>;using Entries=std::array<Pair,4>;using Counts=std::array<U,3>;
inline void Assign(Entries& dst,const Entries& src,Counts& c,U& n,U size,U cap,const std::array<U,3>& controls,bool self){
 if(n>cap||size>cap||cap>4)throw std::invalid_argument("bounded capacity");
 if(self)return;
 auto adjust=[&](U ptr,bool inc){if(!ptr)return;for(unsigned i=0;i<3;++i)if(ptr==controls[i]){if(inc)++c[i];else{if(c[i]<=1)throw std::invalid_argument("terminal");--c[i];}return;}throw std::invalid_argument("control");};
 for(unsigned i=0;i<size;++i){
   if(i>=n){adjust(src[i][1],true);dst[i]=src[i];}
   else{dst[i][0]=src[i][0];if(dst[i][1]!=src[i][1]){adjust(src[i][1],true);adjust(dst[i][1],false);dst[i][1]=src[i][1];}}
 }
 for(unsigned i=size;i<n;++i)adjust(dst[i][1],false);
 n=size;
}
inline W Paintball(W id,W transparent){
 constexpr std::array<W,8> colors={0x171bef00,0x27e8ff00,0x1ead4200,0x8bab1e00,0xff782d00,0xff4ba900,0x27272700,0xe6ffc100};
 if(id<0xd96||id>0xda4||(id-0xd96)%2)throw std::invalid_argument("logging path excluded");
 auto k=(id-0xd96)/2;
 if(k==7)return transparent&1?colors[k]:0;
 return colors[k]|(transparent&1?0:255);
}
}
