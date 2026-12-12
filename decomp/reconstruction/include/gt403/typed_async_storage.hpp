#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::TypedAsyncStorageModel {
using U=std::uint64_t;
using State=std::array<std::uint8_t,80>;
constexpr U Object=0x800100;
inline void Put(State& s,unsigned off,U v,unsigned n=8){for(unsigned i=0;i<n;++i)s.at(off+i)=static_cast<std::uint8_t>(v>>(8*i));}
inline void Construct(State& s,U kind,U point,U object=Object,bool adopted=false){
    if(kind>5||!point||!object)throw std::invalid_argument("domain");
    Put(s,0,point);Put(s,8,adopted?1:0,4);
    if(kind==0)Put(s,16,0);
    else if(kind==1||kind==2)Put(s,12,0,kind==1?4:1);
    else if(kind==3){for(unsigned off:{16,24,32})Put(s,off,0);}
    else if(kind==4){Put(s,16,0);Put(s,24,0,4);Put(s,32,0);Put(s,40,0,4);Put(s,48,0);}
    else{Put(s,24,0,4);Put(s,32,0);Put(s,40,object+24);Put(s,48,object+24);Put(s,56,0);}
}
}
