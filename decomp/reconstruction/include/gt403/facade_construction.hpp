#pragma once
#include "gt403/allocator_families.hpp"
namespace gt403::FacadeConstructionModel {
using U=std::uint64_t;
using Bytes=AllocatorFamiliesModel::Bytes;
using Event=AllocatorFamiliesModel::Event;
using AllocatorFamiliesModel::Get;
using AllocatorFamiliesModel::Put;
using AllocatorFamiliesModel::Heap;
using Result=AllocatorFamiliesModel::Result;
constexpr U Fac=0xd10100,Manager=0xd20100,Profile=0xd30100,Instances=0xd40100,Session=0xd50100,Population=0xd60100;
struct State {AllocatorFamiliesModel::State alloc;Bytes empty=Bytes(32),facade=Bytes(208),manager=Bytes(112),profile=Bytes(72),instances=Bytes(256),session=Bytes(32),population=Bytes(32),singleton=Bytes(8);State(){alloc.handle.resize(128);}};
inline Result Construct(State& s,U kind,U bias,U heap,bool reentrant,U point){
    if(kind>2||!point||Get(s.facade,0x60)!=Profile||Get(s.profile,0x28)!=0)throw std::invalid_argument("domain");
    if(kind==0)return {Profile,{}};
    auto& out=s.alloc.handle;
    auto retain=[](Bytes& b){auto v=Get(b,8,4);if(!v||v>=0x7fffffff)throw std::invalid_argument("reference count");Put(b,8,v+1,4);};
    if(kind==2){
        if(Get(s.facade,0xc0)!=Manager||Get(s.singleton,0)!=Instances)throw std::invalid_argument("initialized facade");
        const U si=Get(s.manager,0x60),pop=Get(s.instances,0xf0);
        if((si&&si!=Session)||(pop&&pop!=Population))throw std::invalid_argument("typed pointer");
        retain(s.facade);Put(out,0,Fac);
        if(si)retain(s.session);
        if(pop)retain(s.population);
        Put(out,8,si);Put(out,16,pop);
    }
    auto r=AllocatorFamiliesModel::Execute(s.alloc,0,bias,24,24,4,0,0x40c00000,heap,true,true,reentrant);
    if(r.value!=heap+24)throw std::invalid_argument("allocation");
    const U off=r.value-Heap;
    Put(s.alloc.payload,off,point);Put(s.alloc.payload,off+8,1,4);Put(s.alloc.payload,off+16,bias+32643200+24);
    Put(out,kind==1?0:24,r.value);r.value=kind==1?0xb00100:0;
    return r;
}
}
