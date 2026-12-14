#pragma once
#include "gt403/allocator_families.hpp"
#include <map>
#include <set>
namespace gt403::RendererOwnedExtraModel {
using namespace AllocatorFamiliesModel;
using Node=std::array<U,2>;
using Tree=std::map<U,Node>;
inline std::vector<U> Destroy(Bytes& a,U layout,bool deleting,U base,U receiver,U point,U root,const Tree& nodes){
 if(layout>1||receiver!=base||a.size()!=0x280)throw std::invalid_argument("fixture");
 std::vector<U> freed;std::set<U> seen;
 auto add=[&](U p){if(p)freed.push_back(p);};
 if(layout==0){
  for(U off:{0x188,0x170,0x158,0x140,0x128})add(Get(a,off));
 }else add(Get(a,0x10));
 if(layout==0){add(Get(a,0xe8));add(Get(a,0xd0));if(Get(a,0xb0)!=root)throw std::invalid_argument("root");
 Put(a,0,point);
 auto erase=[&](auto&& self,U p)->void{if(!p)return;if(!seen.insert(p).second||!nodes.count(p)||seen.size()>3)throw std::invalid_argument("tree");auto n=nodes.at(p);self(self,n[1]);add(p);self(self,n[0]);};
 erase(erase,root);if(seen.size()!=nodes.size())throw std::invalid_argument("unreachable");
 }else{if(root||!nodes.empty()||!deleting)throw std::invalid_argument("state");Put(a,0,point);}
 if(deleting)add(base);
 if(std::set<U>(freed.begin(),freed.end()).size()!=freed.size())throw std::invalid_argument("alias");
 return freed;
}
}
