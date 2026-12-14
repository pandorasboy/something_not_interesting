#pragma once
#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <vector>
namespace gt403::BoundedDestructorChainsModel {
using U=std::uint64_t;
using Bytes=std::vector<U>;
using Regions=std::map<U,Bytes>;
inline U Get(const Bytes& b,U off){
 if(off>b.size()||b.size()-off<8)throw std::invalid_argument("read");
 U x=0;for(U i=0;i<8;++i)x|=b[off+i]<<(i*8);return x;
}
inline void Put(Bytes& b,U off,U x){
 if(off>b.size()||b.size()-off<8)throw std::invalid_argument("write");
 for(U i=0;i<8;++i)b[off+i]=(x>>(8*i))&255;
}
inline std::vector<U> Destroy(Regions& m,U kind,U base,U final){
 if(kind>3||m.at(base).size()!=0x100)throw std::invalid_argument("fixture");
 auto& a=m.at(base);std::set<U> released;std::vector<U> frees;
 auto release=[&](U p){if(!m.count(p)||!released.insert(p).second)throw std::invalid_argument("release");frees.push_back(p);};
 if(kind==0){
  if(final)throw std::invalid_argument("list");
  U p=Get(a,0),prev=base;
  while(p!=base){
   if(!p||released.count(p)||released.size()>=7)throw std::invalid_argument("list chain");
   const auto& n=m.at(p);
   if(n.size()!=64||Get(n,8)!=prev)throw std::invalid_argument("list link");
   const U next=Get(n,0);release(p);prev=p;p=next;
  }
  if(Get(a,8)!=prev||released.size()+1!=m.size())throw std::invalid_argument("list storage");
 }else{
  if(!final)throw std::invalid_argument("vptr");
  Put(a,0,final);
  if(kind==1){U p=Get(a,8);if(p){if(p==base||m.at(p).size()!=32)throw std::invalid_argument("owned");release(p);}if(m.size()!=1+released.size())throw std::invalid_argument("state storage");}
  else if(m.size()!=1)throw std::invalid_argument("type storage");
  if(kind==1||kind==2)release(base);
 }
 return frees;
}
}
