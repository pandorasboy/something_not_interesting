#pragma once
#include "gt403/async_private_construction.hpp"
namespace gt403::HttpAsyncConstructionModel {
using U=std::uint64_t;
using State=AsyncPrivateConstructionModel::State;
using Result=AsyncPrivateConstructionModel::Result;
using AllocatorFamiliesModel::Get;
using AllocatorFamiliesModel::Put;
using AllocatorFamiliesModel::Heap;
inline Result Construct(State& s,U role,U bias,U description,U heap,bool reentrant,bool selector,U stringPoint,U privatePoint,U basePoint,U attr,U opaque,U storagePoint,U responsePoint,U finalPoint){
    if(role>2||s.payload.size()!=1024)throw std::invalid_argument("domain");
    auto r=AsyncPrivateConstructionModel::Execute(s,1,bias,description,heap,reentrant,selector,stringPoint,privatePoint,basePoint,attr,opaque);
    auto store=[&](U p,U v,U n=8){Put(s.payload,p-Heap,v,n);};
    auto allocate=[&](U h,U size){
        if(h+24+size>Heap+s.payload.size())throw std::invalid_argument("allocation");
        r.events.insert(r.events.end(),{{1,bias+0x1f20068,0,0,0},{2,size+28,0,0,h},{3,h,0,24,h},{5,bias+0x1f20068,0,0,0}});
        store(h,h);store(h+8,size+28,4);store(h+12,4,4);store(h+16,0x40c00000,4);store(h+20,0,4);
        Put(s.globals,0,Get(s.globals,0)+1);Put(s.globals,8,Get(s.globals,8)+1);Put(s.globals,16,Get(s.globals,16)+size);
        if(reentrant)Put(s.counter,32,Get(s.counter,32,4)+size+4,4);
        else{Put(s.counter,36,0,1);Put(s.node,40,Get(s.node,40)+size);}
        return h+24;
    };
    U typed=allocate(heap+640,104),resp=typed+16,head=resp+8,m=head+8;
    store(typed,storagePoint);store(typed+8,1,4);store(resp,responsePoint);
    store(m+8,0,4);store(m+16,0);store(m+24,m+8);store(m+32,m+8);store(m+40,0);
    U empty=allocate(heap+800,24);store(empty,stringPoint);store(empty+8,1,4);store(empty+16,bias+32643200+24);
    store(head+56,empty);store(resp+72,0,4);store(resp+76,0,4);store(resp+80,0);
    Put(s.handle,0,finalPoint);Put(s.handle,16,typed);
    return r;
}
}
