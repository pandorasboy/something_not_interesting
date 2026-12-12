#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::CopyLoopFamiliesModel {
using U=std::uint64_t;
using Bytes=std::vector<U>;
using Event=std::array<U,4>;
constexpr U Buffer=0x800100;
struct Result{U value;std::vector<Event> events;};
inline Result Execute(Bytes& bytes,U kind,bool back,U stride,U src,U dst,U n,U target){
 if(kind>1||!stride||stride>4096||n>4||src<Buffer||dst<Buffer||src-Buffer+n*stride>bytes.size()||dst-Buffer+n*stride>bytes.size()||(kind&&stride!=8))throw std::invalid_argument("fixture");
 Result r{back?dst:dst+n*stride,{}};
 auto transfer=[&](U x,U y,U z){r.events.push_back({target,x,y,z});Bytes snapshot(bytes.begin()+y-Buffer,bytes.begin()+y-Buffer+z);std::copy(snapshot.begin(),snapshot.end(),bytes.begin()+x-Buffer);};
 if(kind){if(n)transfer(dst,src,n*stride);}
 else{if(n&&src<dst+n*stride&&dst<src+n*stride)throw std::invalid_argument("overlap");for(U k=0;k<n;++k){U i=back?n-1-k:k;transfer(dst+i*stride,src+i*stride,stride);}}
 return r;
}
}
