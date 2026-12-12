#pragma once
#include "gt403/allocator_families.hpp"
#include <set>
namespace gt403::BackgroundVectorDeleteFamiliesModel {
using namespace AllocatorFamiliesModel;
inline std::vector<U> Release(Bytes& a,Bytes& ctrl,U kind,U base,U sound,U bg,U sentinel){
 if(kind>4||a.size()!=0x280||ctrl.size()!=32)throw std::invalid_argument("fixture");
 std::vector<U> freed;auto add=[&](U p){if(p)freed.push_back(p);};
 if(!kind){add(Get(a,0));return freed;}
 U off=kind==1?0:0x40;
 if(Get(a,off+0x30)||Get(a,off+0x38))throw std::invalid_argument("audio channel");
 for(U i:{8,16,24,32})if(Get(a,off+i)!=sentinel)throw std::invalid_argument("nonempty string");
 if(kind>=3){
  for(U i=0xa0;i<0x220;i+=8)if(Get(a,i))throw std::invalid_argument("texture");
  for(U i:{0x250,0x238,0x220}){U p=Get(a,i);if(Get(a,i+8)!=p||Get(a,i+16)<p||(!p&&Get(a,i+16)))throw std::invalid_argument("vector");add(p);}
 }
 Put(a,off,sound);
 if(kind>=2){Put(a,0,bg);U c=Get(a,0x10);if(c){if(c!=0x900100||Get(ctrl,8,4)<=1)throw std::invalid_argument("shared ownership");Put(ctrl,8,Get(ctrl,8,4)-1,4);}}
 if(kind==4)add(base);
 if(std::set<U>(freed.begin(),freed.end()).size()!=freed.size())throw std::invalid_argument("alias");
 return freed;
}
}
