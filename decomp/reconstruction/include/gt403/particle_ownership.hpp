#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ParticleOwnershipModel {
using U=std::uint64_t;
using W=std::uint32_t;
using Input=std::array<U,17>;
using Result=std::array<U,8>;
// Two preinitialized shared-pointer vectors, retained owners are external.
// Nonterminal release only. Free reports storage relinquishment, not allocator.
inline Result Evaluate(U kind,const Input& x){
 if(kind>1||x[3]>3||x[5]>3)throw std::invalid_argument("bounded vector");
 Result r={x[0],x[1],x[2],0,0,0,0,kind?x[6]:0};
 unsigned n=0;
 if(kind&&x[6]){r[4+n++]=x[6];r[7]=0;}
 for(unsigned v=0;v<2;++v){
   U ptr=x[2*v+7],len=x[2*v+3];
   if(!ptr&&len)throw std::invalid_argument("missing storage");
   for(unsigned i=0;i<len;++i){
      U ctrl=x[11+v*3+i];
      if(ctrl>3)throw std::invalid_argument("control index");
      if(ctrl){if(r[ctrl-1]<=1)throw std::invalid_argument("terminal release");--r[ctrl-1];}
   }
   if(ptr)r[4+n++]=ptr;
 }
 r[3]=n;return r;
}
}
