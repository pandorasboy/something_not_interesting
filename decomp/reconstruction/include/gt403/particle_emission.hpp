#pragma once
#include "gt403/particle_v2_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ParticleEmissionModel {
using namespace ParticleV2StateModel;
using Emitter=std::array<U,12>;
// Type 477: original common allocation-free loop, bounded pool and count.
// No constructor, RNG, live texture resources or special exit dispatch.
inline void Emit(Pool& pool,Emitter& e,W count,W n,U reset_default,U alpha_default){
 if(count>3||n==0||n>4)throw std::invalid_argument("bounded count");
 const W typ=W(e[0]);
 if(typ!=477)throw std::invalid_argument("selected type only");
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
   y-=16.f;
   Put(p,0x17c,0x3e800000,4);Put(p,0xd8,0x3f8000003f800000ULL,8);
   Put(p,0x10c,1,1);Put(p,0x1d1,1,1);Put(p,0x184,to_bits(y),4);
   Put(p,0x100,alpha_default,8);Put(p,0x188,to_bits(x),4);Put(p,0x18c,to_bits(y),4);
   Put(p,0x3c,e[10],4);
   if(e[11]){
     // The fixture supplies finite override velocity via separate input
     // fields in EmitWithOverride; this routine admits no implicit state.
     throw std::invalid_argument("use explicit override");
   }
 }
}
inline void EmitWithOverride(Pool& p,Emitter& e,W count,W n,U reset_default,U alpha_default,const std::array<W,2>& velocity){
 U over=e[11];e[11]=0;
 for(unsigned i=0;i<count;++i){
   // Determine the same selected slot before one iteration.
   unsigned selected=0,minimum=9999;
   for(unsigned j=0;j<n;++j){if(!Get(p[j],0x23c,4)){selected=j;break;}auto priority=unsigned(Get(p[j],0x40,1));if(priority<minimum){minimum=priority;selected=j;}}
   Emit(p,e,1,n,reset_default,alpha_default);
   if(over){Put(p[selected],0x6c,velocity[0],4);Put(p[selected],0x70,velocity[1],4);}
 }
 e[11]=over;
}
}
