#pragma once
#include "gt403/particle_v2_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ParticleEmission203Model {
using namespace ParticleV2StateModel;
using Emitter=std::array<U,14>;
using Arrays=std::array<std::array<unsigned,128>,4>;
// Independently modeled additional exact table arms, no live resources.
inline void Emit(Pool& pool,Arrays& arrays,Emitter& e,W count,W n,U reset_default,U emitter_addr,const std::array<U,4>& arm,const std::array<U,4>& ptr,const std::array<W,2>& velocity){
 if(count==0||count>3||n==0||n>4)throw std::invalid_argument("bounded count");
 const W typ=W(e[0]);
 if(typ!=203)throw std::invalid_argument("selected type only");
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
   U a;
   Put(p,0x228,emitter_addr,8);Put(p,0x17c,0x41f00000,4);Put(p,0x238,1,1);Put(p,0x14c,1,4);
   if(i==0){
     Put(p,0x188,e[12],4);Put(p,0x18c,e[13],4);Put(p,0x1db,1,1);
     a=arm[0];Put(p,0x250,6,4);
   }else{
     a=arm[1];Put(p,0x250,1,4);Put(p,0xa4,0x43340000,4);Put(p,0xd8,arm[2],8);
   }
   for(unsigned j=0;j<8;++j)arrays.at(selected)[j]=unsigned((a>>(j*8))&255);
   if(e[11]){Put(p,0x6c,velocity[0],4);Put(p,0x70,velocity[1],4);}
 }
}
}
