#pragma once
#include "gt403/async_private_construction.hpp"
#include <algorithm>
namespace gt403::JobAsyncWaitConstructorsModel {
using U=std::uint64_t;
using Bytes=AllocatorFamiliesModel::Bytes;
using AllocatorFamiliesModel::Get;
using AllocatorFamiliesModel::Put;
using Result=AsyncPrivateConstructionModel::Result;
struct State {AsyncPrivateConstructionModel::State base;Bytes source=Bytes(128),step=Bytes(40),first=Bytes(32),second=Bytes(32);State(){base.handle.resize(256);}};
inline Result Construct(State& s,U bias,U heap,bool reentrant,bool selector,U stringPoint,U privatePoint,U basePoint,U attr,U opaque,U waitPoint,U memberPoint,U defaultDescription,U timeout){
    auto& o=s.base.handle;
    const auto first=Get(s.source,8),second=Get(s.source,16);
    if(first!=0xd10100u||(second&&second!=0xd20100u))throw std::invalid_argument("control");
    const bool def=Get(s.step,0)==0&&(Get(s.step,8)&1)==0&&Get(s.step,16)==0&&(Get(s.step,24)&1)==0;
    Put(o,0,waitPoint);Put(o,8,0,4);Put(o,12,1,4);Put(o,16,timeout);
    if(def){Put(o,0x18,0x30);Put(o,0x20,1);Put(o,0x28,0);Put(o,0x30,0);Put(o,0x38,defaultDescription);}
    else std::copy(s.step.begin(),s.step.end(),o.begin()+0x18);
    Put(o,0x40,0,4);Put(o,0x44,0,1);Put(o,0x45,0,1);
    Put(o,0x48,memberPoint);Put(o,0x50,first);Put(o,0x58,second);
    auto retain=[](Bytes& c){auto v=Get(c,8,4);if(!v||v>=0x7fffffff)throw std::invalid_argument("refcount");Put(c,8,v+1,4);};
    retain(s.first);if(second)retain(s.second);
    std::fill_n(o.begin()+0x60,40,0);
    // Reuse the independent base semantic model on the exact member bytes.
    // Its outer object writes are relative; all allocated regions retain
    // their original fixture addresses.
    auto whole=o;
    std::copy_n(whole.begin()+0x88,16,o.begin());
    auto r=AsyncPrivateConstructionModel::Execute(s.base,1,bias,0,heap,reentrant,selector,stringPoint,privatePoint,basePoint,attr,opaque);
    std::copy_n(o.begin(),16,whole.begin()+0x88);o=std::move(whole);
    return r;
}
}
