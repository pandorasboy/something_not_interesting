#pragma once
#include <array>
#include <cstdint>
#include <vector>
#include <algorithm>
#include <stdexcept>
namespace gt403::DequeBlockCopyFrontierModel {
using U=std::uint64_t;
using Iter=std::array<U,4>;
using Bytes=std::vector<U>;
using Event=std::array<U,6>;
struct Result{std::array<Iter,4> it;Bytes bytes;std::vector<Event> events;};
inline Result Copy(bool back,bool direct,U stride,U count,U dm,U s,U n,U dest,U target,const std::array<U,2>& maps,const std::array<U,14>& blocks,const std::array<Iter,4>& initial,Bytes bytes){
 if(!stride||count!=512/stride||dm>1||s+n>=7*count||dest+n>=7*count||bytes.size()!=14*count*stride)throw std::invalid_argument("domain");
 auto iter=[&](U j,U k){U node=k/count,off=k%count,p=blocks[j*7+node];return Iter{p+off*stride,p,p+count*stride,maps[j]+node*8};};
 auto index=[&](U j,U k){return (j*7+k/count)*count*stride+(k%count)*stride;};
 const auto first=iter(0,s),last=iter(0,s+n),dst=iter(dm,dest+(back?n:0)),end=iter(dm,dest+(back?0:n));
 if(initial[0]!=first||initial[1]!=last||initial[2]!=dst)throw std::invalid_argument("iterator");
 Result r{initial,std::move(bytes),{}};
 for(U i=0;i<n;++i){
  U k=back?n-1-i:i,from=index(0,s+k),to=index(dm,dest+k);
  U a=iter(dm,dest+k)[0],b=iter(0,s+k)[0];
  if(a==b)throw std::invalid_argument("alias");
  auto src=r.bytes.begin()+from;Bytes snapshot(src,src+stride);
  std::copy(snapshot.begin(),snapshot.end(),r.bytes.begin()+to);
  r.events.push_back({2,target,a,b,0,a});
 }
 if(direct){r.it[back?1:0]=back?first:last;r.it[2]=end;}
 r.it[3]=end;return r;
}
}
