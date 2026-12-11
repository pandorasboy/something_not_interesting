#pragma once
#include "gt403/particle_lifecycle.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ParticleInitModel {
using namespace ParticleLifecycleModel;
using Extra=std::array<unsigned,32>;
using Triple=std::array<W,3>;
using Pair=std::array<W,2>;
inline unsigned Profile(W type){
 switch(type){
 case 43:case 1278:return 0;
 case 534:case 1391:return 1;
 case 8:case 1287:return 2;
 case 44:case 529:return 3;
 case 64:case 1274:return 4;
 case 11:case 1230:return 5;
 case 772:case 1385:return 6;
 case 775:case 1389:return 7;
 case 626:case 1171:return 8;
 case 725:case 1298:return 9;
 case 684:case 1309:return 10;
 case 352:case 360:return 11;
 case 478:case 757:return 12;
 case 76:case 867:return 13;
 default:if(type==0||type>1395)return 14;
 throw std::invalid_argument("untested configuration");
 }
}
inline void Init(Emitter& e,unsigned& extra,W type,const Pair& pos,W duration,W looping,const Defaults& d){
 W id=W(Get(e,0,4));Reset(e,d);
 extra=0;Put(e,4,1,1);Put(e,5,looping&1,1);Put(e,0,id+1u,4);Put(e,0x70,type,4);
 Put(e,8,pos[0],4);Put(e,12,pos[1],4);Put(e,0x18,duration,4);
 auto w=[&](unsigned off,W v){Put(e,off,v,4);};auto b=[&](unsigned off){Put(e,off,1,1);};
 switch(Profile(type)){
 case 0:case 12:w(0x50,1);w(0x28,0);break;
 case 1:case 4:case 13:w(0x20,1);w(0x50,1);break;
 case 2:w(0x50,8);w(0x20,1);w(0x28,0x461c3c00);w(0x30,0);break;
 case 3:w(0x20,1);w(0x28,0);break;
 case 5:w(0x20,1);b(0x2c);break;
 case 6:w(0x20,1);w(0x50,1);w(0x28,0x3e800000);w(0x34,0x3e800000);break;
 case 7:w(0x34,0x447a0000);[[fallthrough]];
 case 8:w(0x20,1);w(0x50,1);b(0x2c);b(0x24);break;
 case 9:w(0x50,1);break;
 case 10:w(0x28,0x3e800000);w(0x20,1);w(0x50,1);break;
 case 11:w(0x28,0x3f4ccccd);w(0x20,1);w(0x34,0x3dcccccd);w(0x50,1);break;
 case 14:break;
 default:throw std::invalid_argument("profile");
 }
}
inline W Evaluate(U kind,Pool& p,Extra& extra,Handle& h,U index,W type,const Pair& pos,W duration,W looping,const Pair& offset,const Triple& color,const Defaults& d){
 if(kind>3||index>=32)throw std::invalid_argument("kind/index");
 W selected=W(index);
 if(kind){
   selected=0xffffffffu;std::int64_t minimum=9999;
   for(unsigned i=0;i<32;++i){
     if(!Get(p[i],4,1)){selected=i;break;}
     auto priority=Signed(W(Get(p[i],0x1c,4)));
     if(priority<minimum){selected=i;minimum=priority;}
   }
 }
 if(selected!=0xffffffffu){
   auto& e=p[selected];
   Init(e,extra[selected],kind==3?h[2]:type,kind==3?Pair{}:pos,kind==3?0:duration,kind==3?0:looping,d);
   if(kind==1){
     for(unsigned j=0;j<2;++j)Put(e,0x10+j*4,to_bits(from_bits(W(Get(e,0x10+j*4,4)))+from_bits(offset[j])),4);
     for(unsigned j=0;j<3;++j)Put(e,0x44+j*4,to_bits(from_bits(color[j])/255.f),4);
   }
 }
 if(kind==3){h[0]=selected;if(selected!=0xffffffffu)h[1]=W(Get(p[selected],0,4));}
 return kind==1||kind==2?selected:0;
}
}
