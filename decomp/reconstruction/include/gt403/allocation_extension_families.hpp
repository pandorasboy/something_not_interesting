#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::AllocationExtensionFamiliesModel {
using U=std::uint64_t;
using Bytes=std::vector<U>;
using Event=std::array<U,5>;
constexpr U Heap=0xc00100, Counter=0x900100, Node=0xa00100;
inline U Get(const Bytes& b,U off,U n=8){U x=0;for(U i=0;i<n;++i)x|=b.at(off+i)<<(i*8);return x;}
inline void Put(Bytes& b,U off,U v,U n=8){for(U i=0;i<n;++i)b.at(off+i)=(v>>(i*8))&255;}
struct State {Bytes globals=Bytes(32),counter=Bytes(80),node=Bytes(64),payload=Bytes(256),handle=Bytes(16);};
struct Result{U value=0;std::vector<Event> events;};
inline Result Execute(State& s,U kind,U bias,U size,U wide,U align,U type,U category,U heap,bool success,bool active,bool reentrant){
 if(kind>4||!align||(align&(align-1))||size>4096||heap<Heap||heap+24+align+size>Heap+s.payload.size()||Get(s.globals,24)!=Counter||Get(s.counter,56)!=Node||Get(s.node,32,4)!=category||Get(s.counter,36,1)!=U(reentrant))throw std::invalid_argument("fixture");
 bool alloc=kind==0||kind==2;
 if(kind==0){size=wide&0xffffffff;type=0;}
 U total=24+align+size,ptr=(heap+24+align-1)&~(align-1),off=ptr-24-Heap;
 if(active!=(alloc?size!=0:Get(s.handle,0)!=0)||(success&&(!alloc||!active)))throw std::invalid_argument("domain");
 Result r;auto event=[&](U id,U a,U b=0,U c=0,U d=0){r.events.push_back({id,a,b,c,d});};
 if(active){
  event(1,bias+0x1f20068);
  if(alloc){
   event(2,total,0,0,success?heap:0);
   if(success){
    event(3,Heap+off,0,24,Heap+off);
    Put(s.payload,off,heap);Put(s.payload,off+8,total,4);Put(s.payload,off+12,align,4);Put(s.payload,off+16,category,4);Put(s.payload,off+20,type,4);
    Put(s.globals,0,Get(s.globals,0)+1);Put(s.globals,8,Get(s.globals,8)+1);Put(s.globals,16,Get(s.globals,16)+size);r.value=ptr;
   }
  }else{
   if(Get(s.handle,0)!=ptr||Get(s.payload,off)!=heap||Get(s.payload,off+8,4)!=total||Get(s.payload,off+12,4)!=align||Get(s.payload,off+16,4)!=category||Get(s.payload,off+20,4)!=type||Get(s.globals,0)==0)throw std::invalid_argument("header");
   Put(s.globals,0,Get(s.globals,0)-1);
  }
  if(success||!alloc){
   if(reentrant){U v=Get(s.counter,32,4);if(!alloc&&v<total-24)throw std::invalid_argument("counter");Put(s.counter,32,alloc?v+total-24:v-total+24,4);}
   else{U v=Get(s.node,40);if(!alloc&&v<=size)throw std::invalid_argument("remaining");Put(s.node,40,alloc?v+size:v-size);}
  }
  if(!alloc)event(4,heap);
  event(5,bias+0x1f20068);
 }
 if(kind==4)Put(s.handle,0,0);
 return r;
}
inline Result ContainerAllocate(State& s,U bias,U count,U stride,U heap,bool success,bool reentrant){
 if(!stride||stride>4096)throw std::invalid_argument("stride");
 const U wide=count*stride,size=wide&0xffffffff;
 return Execute(s,0,bias,size,wide,4,0,0x40c00000,heap,success,size!=0,reentrant);
}
inline Result VectorAllocate(State& s,U bias,U count,U stride,U heap,bool success,bool reentrant){
 if(!count){if(success)throw std::invalid_argument("zero vector");return {};}
 return ContainerAllocate(s,bias,count,stride,heap,success,reentrant);
}
}
