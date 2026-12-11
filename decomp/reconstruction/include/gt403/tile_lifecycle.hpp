#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::TileLifecycleModel {
using U=std::uint64_t;
using Tile=std::array<unsigned,160>;
using Extra=std::array<unsigned,256>;
template<class A> inline U Get(const A& a,unsigned off,unsigned n){
    U v=0;for(unsigned i=0;i<n;++i)v|=U(a.at(off+i))<<(8*i);return v;
}
template<class A> inline void Put(A& a,unsigned off,U v,unsigned n){
    for(unsigned i=0;i<n;++i)a.at(off+i)=unsigned((v>>(8*i))&255);
}
// Empty ownership fields: this is field cleanup, not destruction of a
// live TileExtra or opaque owned resource.
inline void Clear(Tile& a,unsigned salt){
    if(Get(a,0x28,8)||Get(a,0x90,8))throw std::invalid_argument("live ownership");
    Put(a,0x90,0,8);Put(a,4,0,2);Put(a,6,0,4);
    Put(a,0x6c,0,2);Put(a,0x28,0,8);Put(a,0x30,0,1);
    Put(a,0x48,0,1);Put(a,0x3c,0,2);Put(a,0x40,0xffffffffULL,8);
    Put(a,0x34,0,4);Put(a,0x12,0,1);Put(a,0,0xffffffffu,4);
    Put(a,0x84,0,8);Put(a,0x4c,0,8);Put(a,0x5c,0,1);
    Put(a,0x64,0,1);Put(a,0x60,0,4);Put(a,0x5a,salt,2);
}
inline void PlantTreeInitialized(Tile& a,Extra& b,unsigned salt,unsigned fruit,bool mark,unsigned fruit_offset){
    if(!Get(a,0x28,8)||fruit_offset>=b.size())throw std::invalid_argument("existing extra required");
    if(mark){const unsigned flags=unsigned(Get(a,8,2))|8u;Put(a,8,flags,2);Put(a,0x5a,(salt+flags+Get(a,4,2))&0xffffu,2);}
    Put(b,fruit_offset,fruit,1);
}
}
