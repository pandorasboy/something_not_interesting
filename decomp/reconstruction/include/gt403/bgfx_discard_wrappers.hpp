#pragma once
#include <array>
#include <algorithm>
#include <cstdint>
namespace gt403::BgfxDiscardWrappersModel {
using Bytes=std::array<std::uint8_t,0x1a0>;
using Constants=std::array<std::uint8_t,40>;
inline void Discard(Bytes& state,const Constants& c){
 auto set=[&](unsigned at,std::uint64_t v,unsigned n){for(unsigned i=0;i<n;++i)state[at+i]=static_cast<std::uint8_t>(v>>(8*i));};
 std::fill_n(state.begin()+0x88,8,0);std::fill_n(state.begin()+0x98,8,0);
 std::copy_n(c.begin(),16,state.begin()+0x38);std::copy_n(c.begin()+16,16,state.begin()+0x58);
 std::fill_n(state.begin()+0x48,16,0);set(0x18,0xffffffff00000000ULL,8);
 set(0x68,1,4);std::copy_n(c.begin()+32,8,state.begin()+0x6c);set(0x74,0xffff,4);
 state[0x78]=255;std::fill_n(state.begin()+0x7a,8,255);
 set(0x90,0,4);set(0x94,0xffff,2);set(0xa0,0xffff000000000000ULL,8);set(0xa8,0xff000000,4);
 for(unsigned i=0;i<16;++i){const auto off=0xac+12*i;set(off,0,4);set(off+4,0xffff,2);state[off+6]=0;}
 set(0x160,0,4);state[0x18d]=0;
}
}
