#pragma once
#include "gt403/particle_v2_state.hpp"
#include "gt403/particle_init.hpp"
namespace gt403::ParticleActiveModel {
using namespace ParticleV2StateModel;
inline void Update(Bytes& a,U app,U active,W delta,W divisor,U constant){
 if(!app||!active)return;
 auto r=[&](unsigned o){return from_bits(W(Get(a,o,4)));};
 auto w=[&](unsigned o,float v){Put(a,o,to_bits(v),4);};
 auto flag=[&](unsigned o){return Get(a,o,1)!=0;};
 auto mix=[](float x,float y,float t){return x+(y-x)*t;};
 const float dt=float(ParticleLifecycleModel::Signed(delta))/from_bits(divisor);
 const float age=r(0x2c)+dt,life=r(0x17c),t=age/life;
 w(0x2c,age);
 for(unsigned i=0;i<2;++i){
   float v=r(0x6c+i*4);
   if(flag(0x88))v=mix(v,r(0x74+i*4),t);
   if(flag(0x140))v=v+r(0x138+i*4)*age;
   w(0x254+i*4,v);
 }
 Put(a,0x264,Get(a,0x1e4,4),4);
 w(0x1c,flag(0xa0)?mix(r(0x8c),r(0x90),t):r(0x8c));
 for(unsigned i=0;i<2;++i){
   float v=r(0xd8+i*4);if(flag(0xf0))v=mix(v,r(0xe0+i*4),t);w(0x25c+i*4,v);
 }
 float spin=r(0xa4);if(flag(0xb8))spin=mix(spin,r(0xa8),t);
 if(flag(0x1d9)&&flag(0x148))spin=-spin;
 w(0x278,spin);
 float alpha=r(0x100);if(flag(0x10c))alpha=mix(alpha,r(0x104),t);w(0x274,alpha);
 for(unsigned i=0;i<3;++i){
   float v=r(0x11c+i*4);if(flag(0x134))v=mix(v,r(0x128+i*4),t);w(0x268+i*4,v);
 }
 for(unsigned i=0;i<2;++i)w(0x180+i*4,r(0x180+i*4)+r(0x254+i*4)*dt);
 float angle=r(0x1c);if(r(0x144)!=0.f)angle=r(0x144)+angle;
 w(0x1c,angle+spin*age);
 const W frames=W(Get(a,0xc8,4));
 if(frames>=2){
   W frame=W(Get(a,0x27c,4));float timer=r(0xd0);
   if(timer<=0.f&&(flag(0xd4)||frame<frames-1)){
     Put(a,0x27c,frame+1>=frames?0:frame+1,4);
     if(flag(0x1da)){U mode=Get(a,0x250,4);if(mode==6||mode==8)Put(a,0x250,mode==6?8:6,4);}
     timer=r(0xcc);
   }
   w(0xd0,timer-dt);
 }
 if(age>=life){Strong c{};Reset(a,c,{},{},constant);}
}
inline void Launch(ParticleInitModel::Pool& p,ParticleInitModel::Extra& extra,W type,const ParticleInitModel::Pair& pos,const ParticleInitModel::Pair& target,const ParticleInitModel::Defaults& d){
 using namespace ParticleInitModel;
 if(!type)return;
 W selected=0xffffffffu;std::int64_t minimum=9999;
 for(unsigned i=0;i<32;++i){
   if(!ParticleLifecycleModel::Get(p[i],4,1)){selected=i;break;}
   auto priority=ParticleLifecycleModel::Signed(W(ParticleLifecycleModel::Get(p[i],0x1c,4)));
   if(priority<minimum){minimum=priority;selected=i;}
 }
 if(selected==0xffffffffu)throw std::invalid_argument("saturated launch excluded");
 Init(p[selected],extra[selected],type,pos,0,0,d);
 for(unsigned i=0;i<2;++i)ParticleLifecycleModel::Put(p[selected],0x54+i*4,target[i],4);
}
}
