#pragma once
#include "gt403/game_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ParticleLifecycleModel {
using U=std::uint64_t;using W=std::uint32_t;
using GameStateModel::from_bits;using GameStateModel::to_bits;
using Emitter=std::array<unsigned,160>;
using Pool=std::array<Emitter,32>;
using Handle=std::array<W,3>;
using Defaults=std::array<unsigned,16>;
template<class A> inline U Get(const A& a,unsigned off,unsigned n){
 U v=0;for(unsigned i=0;i<n;++i)v|=U(a.at(off+i))<<(8*i);return v;
}
template<class A> inline void Put(A& a,unsigned off,U v,unsigned n){
 for(unsigned i=0;i<n;++i)a.at(off+i)=unsigned((v>>(8*i))&255);
}
inline std::int64_t Signed(W v){return v<0x80000000u?std::int64_t(v):std::int64_t(v)-0x100000000LL;}
inline void Reset(Emitter& a,const Defaults& d){
 Put(a,0x18,0x100000000ULL,8);Put(a,0x5c,0x3f8000003f800000ULL,8);
 for(auto p:std::array<std::array<unsigned,2>,17>{{{0x70,4},{0x2c,1},{0x24,1},{0x28,4},{0x20,4},{8,8},{0x10,8},{0x39,8},{0x34,8},{0x30,4},{0x74,2},{0x80,2},{0x84,4},{0x88,4},{0x64,4},{0x90,8},{0x7c,4}}})Put(a,p[0],0,p[1]);
 Put(a,0x78,0x3f800000,4);for(unsigned i=0;i<16;++i)a[0x44+i]=d[i];
}
inline void Disable(Emitter& a,const Defaults& d){Put(a,4,0,1);Put(a,0x70,0,4);Put(a,0x98,0,4);Reset(a,d);}
inline void Toggle(Pool& p,Handle& h,bool enable,const Defaults& d){
 const bool valid=h[0]<32&&Get(p[h[0]],0x70,4)==h[2]&&Get(p[h[0]],0,4)==h[1];
 if(enable&&!valid)throw std::invalid_argument("creation excluded");
 if(!enable&&valid){Disable(p[h[0]],d);h[0]=0xffffffffu;}
}
inline void Update(Emitter& a,W delta,W denom,const Defaults& d){
 if(!Get(a,4,1)||!Get(a,0x70,4))return;
 const float dt=float(Signed(delta))/from_bits(denom);
 float delay=from_bits(W(Get(a,0x7c,4)))-dt;
 Put(a,0x7c,to_bits(delay),4);if(delay>0)return;
 float timer=from_bits(W(Get(a,0x30,4)))-dt;
 float age=from_bits(W(Get(a,0x94,4)))+dt;
 Put(a,0x30,to_bits(timer),4);Put(a,0x94,to_bits(age),4);
 const auto count=Signed(W(Get(a,0x20,4)));
 if(timer<=0&&(!Get(a,0x74,1)||count>=1))throw std::invalid_argument("emission excluded");
 if((timer>0&&count>0) || ((timer<=0||count<=0)&&Get(a,0x24,1))){
   float life=from_bits(W(Get(a,0x28,4)))-dt;
   Put(a,0x28,to_bits(life),4);
   if(life>0||Get(a,0x2c,1))return;
 }
 Disable(a,d);
}
inline void Evaluate(U kind,Pool& p,Handle& h,U index,U enable,W delta,W denom,const Defaults& d){
 if(kind==0)Toggle(p,h,enable!=0,d);
 else if(kind==1)Update(p.at(index),delta,denom,d);
 else if(kind==2){for(auto& a:p)if(Get(a,4,1))Update(a,delta,denom,d);}
 else throw std::invalid_argument("kind");
}
}
