#pragma once
#include "gt403/inline_shared_dispose.hpp"
#include <map>
#include <set>
#include <vector>
namespace gt403::JsonCowDisposeModel {
using namespace InlineSharedDisposeModel;
using Node=std::array<U,4>;
using Tree=std::map<U,Node>;
using Blocks=std::array<Control,4>;
using Addresses=std::array<U,4>;
inline void Decrement(Control& c,U off,U min){
 U count=Read(c,off,4);
 if(count<min||count>0x7fffffff)throw std::invalid_argument("nonterminal count");
 --count;for(U i=0;i<4;++i)c[off+i]=unsigned((count>>(8*i))&255);
}
inline std::vector<U> Destroy(Bytes& a,Blocks& b,const Addresses& ptr,U kind,U point,U sentinel,U root,const Tree& nodes){
 auto key=[&](U p){if(p==sentinel)return;auto j=p==ptr[2]+24?2:p==ptr[3]+24?3:4;if(j==4)throw std::invalid_argument("key rep");Decrement(b[j],16,1);};
 auto shared=[&](U p){if(!p)return;auto j=p==ptr[0]?0:p==ptr[1]?1:2;if(j==2)throw std::invalid_argument("shared");Decrement(b[j],8,2);};
 if(kind<2)Put(a,16,point);
 std::vector<U> freed;std::set<U> seen;
 auto erase=[&](auto&& self,U p)->void{
  if(!p)return;
  if(!seen.insert(p).second||!nodes.count(p)||seen.size()>3)throw std::invalid_argument("tree");
  auto n=nodes.at(p);self(self,n[1]);shared(n[3]);key(n[2]);freed.push_back(p);self(self,n[0]);
 };
 if(kind==0){if(!nodes.empty()||Load(a,24)!=root)throw std::invalid_argument("string");key(root);}
 else if(kind<=2){if(kind==1&&Load(a,40)!=root)throw std::invalid_argument("object");erase(erase,root);}
 else throw std::invalid_argument("kind");
 if(seen.size()!=nodes.size())throw std::invalid_argument("unreachable nodes");
 return freed;
}
}
