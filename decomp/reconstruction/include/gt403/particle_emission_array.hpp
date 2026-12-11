#pragma once
#include "gt403/particle_v2_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ParticleEmissionArrayModel {
using namespace ParticleV2StateModel;
using Emitter=std::array<U,14>;
using Arrays=std::array<std::array<unsigned,128>,4>;
// Independently modeled additional exact table arms, no live resources.
inline void Emit(Pool& pool,Arrays& arrays,Emitter& e,W count,W n,U reset_default,U emitter_addr,const std::array<U,4>& arm,const std::array<U,4>& ptr,const std::array<W,2>& velocity){
 if(count==0||count>3||n==0||n>4)throw std::invalid_argument("bounded count");
 const W typ=W(e[0]);
 if(typ!=7&&typ!=63&&typ!=143&&typ!=39&&typ!=47)throw std::invalid_argument("selected type only");
 for(unsigned i=0;i<count;++i){
   e[1]^=1;
   W selected=0xffffffffu;unsigned minimum=9999;
   for(unsigned j=0;j<n;++j){
     if(!Get(pool[j],0x23c,4)){selected=j;break;}
     unsigned priority=unsigned(Get(pool[j],0x40,1));
     if(priority<minimum){minimum=priority;selected=j;}
   }
   auto& p=pool.at(selected);
   // InitV2 writes these base fields, then both its own reset and
   // the emitter's explicit reset execute. The final age/type writes
   // below are part of the emission loop, not InitV2.
   Put(p,0x23c,typ,4);Put(p,0xc,e[2],4);Put(p,0x10,e[3],4);
   Put(p,0x1c,e[4],4);Put(p,0x20,0,4);Zero(p,0x38,4);Zero(p,0x60,8);
   Put(p,0x40,100,1);Zero(p,0x14,8);
   Strong c{};Reset(p,c,{},{},reset_default);Reset(p,c,{},{},reset_default);
   Put(p,0x23c,typ,4);
   float x=from_bits(W(e[2]))+from_bits(W(e[5]));
   float y=from_bits(W(e[3]))+from_bits(W(e[6]));
   Put(p,0x180,to_bits(x),4);Put(p,0x184,to_bits(y),4);
   Put(p,0x11c,e[7],4);Put(p,0x120,e[8],4);Put(p,0x124,e[9],4);Zero(p,0x2c,4);
   if(Get(p,0xc0,8)!=ptr.at(selected))throw std::invalid_argument("array identity");
   U a=0;
   switch(typ){
   case 7:
     Put(p,0x17c,0x44164000,4);Put(p,0xc8,1,4);a=arm[0];
     Put(p,0x228,emitter_addr,8);Put(p,0x238,1,1);Put(p,0xd8,0x4000000040000000ULL,8);Put(p,0x40,255,1);break;
   case 63:
     Put(p,0x17c,0x3e800000,4);Put(p,0xd8,arm[0],8);Put(p,0xe0,arm[1],8);Put(p,0xf0,1,1);
     a=arm[2];Put(p,0x11c,arm[3],8);Zero(p,0x124,4);break;
   case 143:{
     Put(p,0x17c,0x3e800000,4);Put(p,0x188,e[12],4);Put(p,0x18c,e[13],4);
     float dx=from_bits(W(e[12]))-from_bits(W(e[2])),dy=from_bits(W(e[13]))-from_bits(W(e[3]));
     Put(p,0x6c,to_bits(dx*4.f),4);Put(p,0x70,to_bits(dy*4.f),4);Put(p,0x141,1,1);a=arm[0];break;}
   case 39:
     Put(p,0x17c,0x3f000000,4);Put(p,0x184,to_bits(y-16.f),4);Zero(p,0x104,4);Put(p,0x10c,1,1);
     Put(p,0xd8,arm[0],8);a=0x0000000d0000000dULL;Put(p,0x1d1,1,1);Put(p,0x178,1,1);break;
   case 47:
     Put(p,0x17c,0x3f000000,4);a=arm[0];Put(p,0x10c,1,1);Put(p,0xf0,1,1);Zero(p,0x104,4);
     Put(p,0xe0,0x4000000040000000ULL,8);Put(p,0x148,from_bits(W(e[12]))<x,1);break;
   }
   for(unsigned j=0;j<8;++j)arrays.at(selected)[j]=unsigned((a>>(j*8))&255);
   if(e[11]){Put(p,0x6c,velocity[0],4);Put(p,0x70,velocity[1],4);}
 }
}
}
