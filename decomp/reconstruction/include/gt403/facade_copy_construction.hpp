#pragma once
#include "gt403/facade_construction.hpp"
namespace gt403::FacadeCopyConstructionModel {
using U=std::uint64_t;
using Bytes=AllocatorFamiliesModel::Bytes;
using Event=AllocatorFamiliesModel::Event;
using AllocatorFamiliesModel::Get;
using AllocatorFamiliesModel::Put;
using AllocatorFamiliesModel::Heap;
using Result=AllocatorFamiliesModel::Result;
using namespace FacadeConstructionModel;
struct State {FacadeConstructionModel::State base;Bytes source=Bytes(32);};
inline Result Construct(State& s,U bias,U heap,bool reentrant,U point){
    auto& a=s.base;auto& out=a.alloc.handle;
    if(!point||Get(s.source,0)!=Fac||Get(a.facade,0x60)!=Profile||Get(a.profile,0x28)||Get(a.singleton,0)!=Instances)throw std::invalid_argument("domain");
    const U si=Get(s.source,8),pop=Get(a.instances,0xf0);
    if((si&&si!=Session)||(pop&&pop!=Population))throw std::invalid_argument("typed pointer");
    auto retain=[](Bytes& b){auto v=Get(b,8,4);if(!v||v>=0x7fffffff)throw std::invalid_argument("refcount");Put(b,8,v+1,4);};
    retain(a.facade);if(si)retain(a.session);if(pop)retain(a.population);
    Put(out,0,Fac);Put(out,8,si);Put(out,16,pop);
    auto r=AllocatorFamiliesModel::Execute(a.alloc,0,bias,24,24,4,0,0x40c00000,heap,true,true,reentrant);
    if(r.value!=heap+24)throw std::invalid_argument("allocation");
    const U off=r.value-Heap;
    Put(a.alloc.payload,off,point);Put(a.alloc.payload,off+8,1,4);Put(a.alloc.payload,off+16,bias+32643200+24);
    Put(out,24,r.value);r.value=0;
    return r;
}
}
