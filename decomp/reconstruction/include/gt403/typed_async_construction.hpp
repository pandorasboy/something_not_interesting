#pragma once
#include "gt403/async_private_construction.hpp"
#include "gt403/typed_async_storage.hpp"
namespace gt403::TypedAsyncConstructionModel {
using U=std::uint64_t;
using State=AsyncPrivateConstructionModel::State;
using Result=AsyncPrivateConstructionModel::Result;
using AllocatorFamiliesModel::Get;
using AllocatorFamiliesModel::Put;
using AllocatorFamiliesModel::Heap;
inline Result Construct(State& s,U role,U vk,U size,U bias,U description,U heap,bool reentrant,bool selector,U stringPoint,U privatePoint,U basePoint,U attr,U opaque,U storagePoint,U finalPoint){
    constexpr std::array<U,6> sizes{24,16,16,40,56,64};
    if(role>1||vk>=sizes.size()||size!=sizes[vk])throw std::invalid_argument("domain");
    auto r=AsyncPrivateConstructionModel::Execute(s,1,bias,description,heap,reentrant,selector,stringPoint,privatePoint,basePoint,attr,opaque);
    const U h=heap+640,p=h+24;
    if(p+80>Heap+s.payload.size())throw std::invalid_argument("storage");
    r.events.insert(r.events.end(),{{1,bias+0x1f20068,0,0,0},{2,size+28,0,0,h},{3,h,0,24,h},{5,bias+0x1f20068,0,0,0}});
    const U off=h-Heap;
    Put(s.payload,off,h);Put(s.payload,off+8,size+28,4);Put(s.payload,off+12,4,4);Put(s.payload,off+16,0x40c00000,4);Put(s.payload,off+20,0,4);
    Put(s.globals,0,Get(s.globals,0)+1);Put(s.globals,8,Get(s.globals,8)+1);Put(s.globals,16,Get(s.globals,16)+size);
    if(reentrant)Put(s.counter,32,Get(s.counter,32,4)+size+4,4);
    else{Put(s.counter,36,0,1);Put(s.node,40,Get(s.node,40)+size);}
    Put(s.handle,0,finalPoint);Put(s.handle,16,p);
    TypedAsyncStorageModel::State value{};
    for(U i=0;i<value.size();++i)value[i]=static_cast<std::uint8_t>(s.payload.at(p-Heap+i));
    TypedAsyncStorageModel::Construct(value,vk,storagePoint,p,true);
    for(U i=0;i<value.size();++i)s.payload.at(p-Heap+i)=value[i];
    return r;
}
}
