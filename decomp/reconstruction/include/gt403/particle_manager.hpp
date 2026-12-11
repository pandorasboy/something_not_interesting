#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ParticleManagerModel {
using U=std::uint64_t;using W=std::uint32_t;using Bytes=std::array<U,5>;
struct Input{U kind,op,typeinfo,dst,src,fresh,size;Bytes source,initial;};
struct Result{U dst,allocated,freed;Bytes copy;};
inline Result Evaluate(const Input& x){
 if(x.kind>2||x.size!=(x.kind?32u:40u))throw std::invalid_argument("capture");
 Result r{x.dst,0,0,x.initial};
 switch(W(x.op)){
 case 0:r.dst=x.typeinfo;break;
 case 1:r.dst=x.src;break;
 case 2:
   if(!x.src||!x.fresh||x.fresh==x.src)throw std::invalid_argument("fresh clone");
   r.dst=x.fresh;r.allocated=x.size;
   for(unsigned i=0;i<x.size/8;++i)r.copy[i]=x.source[i];
   break;
 case 3:r.freed=x.dst;break;
 default:break;
 }
 return r;
}
}
