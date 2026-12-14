#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <vector>
namespace gt403::RendererBucketCurveModel {
using U=std::uint64_t;
using Bytes=std::vector<U>;
using Regions=std::map<U,Bytes>;
using Event=std::array<U,3>;
inline U Get(const Bytes& b,U off){
 if(off>b.size()||b.size()-off<8)throw std::invalid_argument("read");
 U x=0;for(U i=0;i<8;++i)x|=b[off+i]<<(i*8);return x;
}
inline void Put(Bytes& b,U off,U x){
 if(off>b.size()||b.size()-off<8)throw std::invalid_argument("write");
 for(U i=0;i<8;++i)b[off+i]=(x>>(8*i))&255;
}
inline std::vector<Event> Destroy(Regions& m,U kind,bool deleting,U base,U final,U curve){
 if(kind>2||m.at(base).size()!=0x280||(kind==2&&!deleting))throw std::invalid_argument("fixture");
 auto& a=m.at(base);std::set<U> released;std::vector<Event> events;
 auto release=[&](U p){if(!p)return;if(!m.count(p)||!released.insert(p).second)throw std::invalid_argument("release");events.push_back({0,p,0});};
 if(kind==2){
  if(!curve)throw std::invalid_argument("curve");
  Put(a,0,final);Put(a,0x60,curve);release(Get(a,0x70));Put(a,0x30,curve);release(Get(a,0x40));
 }else{
  if(curve)throw std::invalid_argument("curve");
  const U off=0x128+8*kind,bucket=Get(a,off),count=Get(a,off+8),inlineBucket=base+off+48;
  U p=Get(a,off+16),nodes=0;
  while(p){if(++nodes>3||released.count(p)||p==base||p==bucket)throw std::invalid_argument("list");
   U next=Get(m.at(p),0);release(p);p=next;}
  if(nodes!=Get(a,off+24)||!count||count>5)throw std::invalid_argument("buckets");
  if(bucket==inlineBucket){if(count!=1)throw std::invalid_argument("inline");std::fill_n(a.begin()+off+48,8,0);}
  else{auto& b=m.at(bucket);if(b.size()!=count*8||released.count(bucket)||bucket==base)throw std::invalid_argument("heap bucket");std::fill(b.begin(),b.end(),0);}
  events.push_back({1,bucket,count*8});Put(a,off+16,0);Put(a,off+24,0);
  if(bucket!=inlineBucket)release(bucket);
  release(Get(a,0xe8));release(Get(a,0xd0));Put(a,0,final);
  std::set<U> seen;
  auto erase=[&](auto&& self,U at)->void{
   if(!at)return;
   if(at==base||released.count(at)||!seen.insert(at).second||seen.size()>3)throw std::invalid_argument("tree");
   auto& b=m.at(at);U l=Get(b,16),r=Get(b,24);
   self(self,r);release(at);self(self,l);
  };
  erase(erase,Get(a,0xb0));
 }
 if(deleting)release(base);
 return events;
}
}
