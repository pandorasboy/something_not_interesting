#pragma once
#include "gt403/allocation_extension_families.hpp"
namespace gt403::AllocateCopyPointerFamiliesModel {
using namespace AllocationExtensionFamiliesModel;
inline Result CopyRange(State& s,const Bytes& source,U stride,U used,U dest,U target){
 if(!stride||stride>4096||used>4||used*stride>source.size()||(used&&(dest<Heap||dest-Heap+used*stride>s.payload.size())))throw std::invalid_argument("copy interval");
 Result r{dest+used*stride,{}};
 for(U i=0;i<used;++i){U p=dest+i*stride;U off=i*stride;r.events.push_back({6,0xb00100,p,0x800100+off,target});for(U j=0;j<stride;++j)s.payload.at(p-Heap+j)=source.at(off+j);}
 return r;
}
inline Result AllocateAndCopy(State& s,const Bytes& source,U bias,U count,U stride,U heap,bool success,bool reentrant,U used,U target){
 if(used>count||(!success&&used))throw std::invalid_argument("allocation domain");
 auto r=VectorAllocate(s,bias,count,stride,heap,success,reentrant);
 auto c=CopyRange(s,source,stride,used,r.value,target);
 r.events.insert(r.events.end(),c.events.begin(),c.events.end());return r;
}
}
