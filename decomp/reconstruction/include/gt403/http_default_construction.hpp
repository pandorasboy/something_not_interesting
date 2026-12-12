#pragma once
#include "gt403/allocator_families.hpp"
namespace gt403::HttpDefaultConstructionModel {
using U=std::uint64_t;
using Bytes=AllocatorFamiliesModel::Bytes;
using Event=AllocatorFamiliesModel::Event;
using AllocatorFamiliesModel::Put;
using AllocatorFamiliesModel::Heap;
constexpr U Handle=0xb00100;
struct State {AllocatorFamiliesModel::State alloc;Bytes empty=Bytes(32);State(){alloc.handle.resize(128);}};
using Result=AllocatorFamiliesModel::Result;
inline Result Construct(State& s,U kind,U bias,U heap,bool reentrant,U ip,U rp,U tp){
    if(kind>5||!ip||!rp||!tp)throw std::invalid_argument("domain");
    const U sentinel=bias+32643200,internal=heap+24;
    auto store=[&](U p,U v,U n=8){if(p>=Heap&&p+n<=Heap+s.alloc.payload.size())Put(s.alloc.payload,p-Heap,v,n);else if(p>=Handle&&p+n<=Handle+s.alloc.handle.size())Put(s.alloc.handle,p-Handle,v,n);else throw std::invalid_argument("address");};
    Result r;
    auto content=[&](U p,bool adopted){store(p,ip);store(p+8,adopted,4);store(p+16,sentinel+24);};
    auto string=[&](U p){r=AllocatorFamiliesModel::Execute(s.alloc,0,bias,24,24,4,0,0x40c00000,heap,true,true,reentrant);if(r.value!=internal)throw std::invalid_argument("allocation");r.value=0;content(internal,true);store(p,internal);};
    auto header=[&](U p){const U m=p+8;store(m+8,0,4);store(m+16,0);store(m+24,m+8);store(m+32,m+8);store(m+40,0);string(p+56);};
    auto response=[&](U p){store(p,rp);header(p+8);store(p+72,0,4);store(p+76,0,4);store(p+80,0);};
    switch(kind){case 0:r.value=sentinel+24;break;case 1:content(Handle,false);break;case 2:string(Handle);break;case 3:header(Handle);break;case 4:response(Handle);break;case 5:store(Handle,tp);store(Handle+8,0,4);response(Handle+16);break;}
    return r;
}
}
