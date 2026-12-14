#pragma once
#include "gt403/allocator_families.hpp"
#include <map>
#include <set>
namespace gt403::RendererDeletingFrontierModel {
using namespace AllocatorFamiliesModel;
using Node=std::array<U,2>;
using Tree=std::map<U,Node>;
inline std::vector<U> Destroy(Bytes& a,U kind,bool deleting,U base,U receiver,U point,U root,const Tree& nodes){
 if((kind!=1&&kind!=2)||!deleting||receiver!=base+(kind==1?0x128:0)||a.size()!=0x280)throw std::invalid_argument("fixture");
 std::vector<U> freed;std::set<U> seen;
 auto add=[&](U p){if(p)freed.push_back(p);};
 if(kind==0){Put(a,0,point);Put(a,8,0);}
 else{
  if(kind==2){for(U off:{0x258,0x250,0x248,0x228}){add(Get(a,off));if(off!=0x228)Put(a,off,0);}}
  if(kind==2)for(U off:{0x200,0x1e0,0x1c0,0x1a0,0x188,0x170,0x158,0x140,0x128})add(Get(a,off));
  add(Get(a,0xe8));add(Get(a,0xd0));if(Get(a,0xb0)!=root)throw std::invalid_argument("root");
  Put(a,0,point);
  auto erase=[&](auto&& self,U p)->void{if(!p)return;if(!seen.insert(p).second||!nodes.count(p)||seen.size()>3)throw std::invalid_argument("tree");auto n=nodes.at(p);self(self,n[1]);add(p);self(self,n[0]);};
  erase(erase,root);if(seen.size()!=nodes.size())throw std::invalid_argument("unreachable");
 }
 if(deleting)add(base);
 if(std::set<U>(freed.begin(),freed.end()).size()!=freed.size())throw std::invalid_argument("alias");
 return freed;
}
}
