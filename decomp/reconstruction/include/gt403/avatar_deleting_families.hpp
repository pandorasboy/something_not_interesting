#pragma once
#include "gt403/scalar_state_dispose.hpp"
#include <map>
#include <set>
#include <vector>
namespace gt403::AvatarDeletingFamiliesModel {
using namespace ScalarStateDisposeModel;
using Node=std::array<U,2>;
using Tree=std::map<U,Node>;
inline std::vector<U> Destroy(Bytes& a,U kind,U base,U point,U root,const std::array<U,2>& owned,const Tree& nodes){
 if(kind>4)throw std::invalid_argument("kind");
 bool generic=kind==2||kind==4;std::vector<U> freed;std::set<U> seen;
 if(generic){
  if(Load(a,0xe8)!=owned[0]||Load(a,0xd0)!=owned[1])throw std::invalid_argument("owned fields");
  for(auto p:owned)if(p)freed.push_back(p);
 }else if(owned[0]||owned[1])throw std::invalid_argument("owned");
 if(kind){
  if(Load(a,0xb0)!=root)throw std::invalid_argument("tree root");
  Put(a,0,point);
 }
 auto erase=[&](auto&& self,U p)->void{
  if(!p)return;
  if(!seen.insert(p).second||!nodes.count(p)||seen.size()>3)throw std::invalid_argument("tree");
  auto n=nodes.at(p);self(self,n[1]);freed.push_back(p);self(self,n[0]);
 };
 erase(erase,root);if(seen.size()!=nodes.size())throw std::invalid_argument("unreachable");
 if(kind>=3)freed.push_back(base);
 if(std::set<U>(freed.begin(),freed.end()).size()!=freed.size())throw std::invalid_argument("alias");
 return freed;
}
}
