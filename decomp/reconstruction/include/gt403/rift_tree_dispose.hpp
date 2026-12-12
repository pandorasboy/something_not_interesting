#pragma once
#include "gt403/multi_state_dispose.hpp"
#include <map>
#include <set>
namespace gt403::RiftTreeDisposeModel {
using namespace MultiStateDisposeModel;
using Node=std::array<U,3>;
using Tree=std::map<U,Node>;
inline void Erase(U root,const Tree& nodes,Fields& freed,std::set<U>& seen){
 if(!root)return;
 if(!seen.insert(root).second||!nodes.count(root)||seen.size()>6)throw std::invalid_argument("tree domain");
 auto n=nodes.at(root);
 Erase(n[1],nodes,freed,seen);
 if(n[2])freed.push_back(n[2]);
 freed.push_back(root);
 Erase(n[0],nodes,freed,seen);
}
inline Fields Destroy(Bytes& a,U kind,U point,const Fields& roots,U owned,const Tree& nodes){
 Fields freed;std::set<U> seen;
 if(kind<2){
   if(roots.size()!=2||Load(a,16+0x60)!=roots[0]||Load(a,16+0x30)!=roots[1]||Load(a,24)!=owned)throw std::invalid_argument("state domain");
   Put(a,16,point);
 }else if(roots.size()!=1||owned)throw std::invalid_argument("erase domain");
 for(U r:roots)Erase(r,nodes,freed,seen);
 if(seen.size()!=nodes.size())throw std::invalid_argument("unreachable nodes");
 if(owned)freed.push_back(owned);
 return freed;
}
}
