#pragma once
#include "gt403/job_async_wait_constructors.hpp"
namespace gt403::JobUbiservicesCopyConstructorsModel {
using U=std::uint64_t;
using Bytes=AllocatorFamiliesModel::Bytes;
using AllocatorFamiliesModel::Get;
using AllocatorFamiliesModel::Put;
using AllocatorFamiliesModel::Heap;
using Result=AsyncPrivateConstructionModel::Result;
constexpr U Fac=0xe10100,Manager=0xe20100,Profile=0xe30100,Instances=0xe40100,Session=0xe50100,Population=0xe60100;
struct State {JobAsyncWaitConstructorsModel::State wait;Bytes facade=Bytes(208),manager=Bytes(112),profile=Bytes(72),instances=Bytes(256),session=Bytes(32),population=Bytes(32),singleton=Bytes(8),copySource=Bytes(32);State(){wait.base.payload.resize(2048);}};
inline Result Construct(State& s,U bias,U heap,bool reentrant,bool selector,U stringPoint,U privatePoint,U basePoint,U attr,U opaque,U waitPoint,U memberPoint,U defaultDescription,U timeout,U finalPoint,U httpPoint,U storagePoint,U responsePoint){
    auto r=JobAsyncWaitConstructorsModel::Construct(s.wait,bias,heap,reentrant,selector,stringPoint,privatePoint,basePoint,attr,opaque,waitPoint,memberPoint,defaultDescription,timeout);
    auto& a=s.wait.base;auto& o=a.handle;
    auto store=[&](U p,U v,U n=8){if(p<Heap||p+n>Heap+a.payload.size())throw std::invalid_argument("payload");Put(a.payload,p-Heap,v,n);};
    auto allocate=[&](U h,U size){
        if(h+24+size>Heap+a.payload.size()||h%4)throw std::invalid_argument("allocation");
        r.events.insert(r.events.end(),{{1,bias+0x1f20068,0,0,0},{2,size+28,0,0,h},{3,h,0,24,h},{5,bias+0x1f20068,0,0,0}});
        store(h,h);store(h+8,size+28,4);store(h+12,4,4);store(h+16,0x40c00000,4);store(h+20,0,4);
        Put(a.globals,0,Get(a.globals,0)+1);Put(a.globals,8,Get(a.globals,8)+1);Put(a.globals,16,Get(a.globals,16)+size);
        if(reentrant)Put(a.counter,32,Get(a.counter,32,4)+size+4,4);
        else{Put(a.counter,36,0,1);Put(a.node,40,Get(a.node,40)+size);}
        return h+24;
    };
    auto retain=[](Bytes& b){auto v=Get(b,8,4);if(!v||v>=0x7fffffff)throw std::invalid_argument("refcount");Put(b,8,v+1,4);};
    if(Get(s.copySource,0)!=Fac||Get(s.facade,0x60)!=Profile||Get(s.profile,0x28)||Get(s.singleton,0)!=Instances)throw std::invalid_argument("initialized facade");
    const U si=Get(s.copySource,8),pop=Get(s.instances,0xf0);
    if((si&&si!=Session)||(pop&&pop!=Population))throw std::invalid_argument("typed pointer");
    retain(s.facade);if(si)retain(s.session);if(pop)retain(s.population);
    Put(o,0x98,Fac);Put(o,0xa0,si);Put(o,0xa8,pop);
    const U fc=allocate(heap+640,24);
    store(fc,stringPoint);store(fc+8,1,4);store(fc+16,bias+32643200+24);Put(o,0xb0,fc);
    Put(o,0,finalPoint);
    // Second allocating AsyncResultBase, with a disjoint private object,
    // error representation, internal string and critical section.
    const U h=heap+768,p=allocate(h+384,176);
    Put(o,0xb8,httpPoint);Put(o,0xc0,p);
    store(p,privatePoint);store(p+8,1,4);store(p+16,0);store(p+24,0);store(p+32,0);
    const U rep=allocate(h,28);store(rep,3);store(rep+8,3);store(rep+16,0,4);
    for(U i=0;i<4;++i)store(rep+24+i,a.source.at(i),1);
    r.lengths.push_back({bias+0x187ae40,3});r.copies.push_back({rep+24,bias+0x187ae40,3});
    const U content=allocate(h+128,24);store(content,stringPoint);store(content+8,1,4);store(content+16,rep+24);
    store(p+0x28,0x7fffffff,4);store(p+0x30,content);store(p+0x38,0);store(p+0x40,0xffffffff,4);
    const U mutex=allocate(h+256,56);store(mutex+4,opaque,4);store(mutex+48,bias+0x187df08);
    r.pthread.insert(r.pthread.end(),{{1,attr,0,attr,0},{2,attr,1,attr,1},{3,mutex+4,attr,mutex+4,opaque}});
    store(p+0x48,mutex);for(U off:{0x50,0x58,0x60,0x68})store(p+off,0);
    store(p+0x70,0,1);store(p+0x80,0,4);store(p+0x88,0);store(p+0x90,p+0x80);store(p+0x98,p+0x80);store(p+0xa0,0);store(p+0xa8,0,1);
    const U typed=allocate(h+640,104),resp=typed+16,head=resp+8,m=head+8;
    Put(o,0xc8,typed);store(typed,storagePoint);store(typed+8,1,4);store(resp,responsePoint);
    store(m+8,0,4);store(m+16,0);store(m+24,m+8);store(m+32,m+8);store(m+40,0);
    const U empty=allocate(h+800,24);store(empty,stringPoint);store(empty+8,1,4);store(empty+16,bias+32643200+24);
    store(head+56,empty);store(resp+72,0,4);store(resp+76,0,4);store(resp+80,0);
    Put(o,0xd0,0);Put(o,0xd8,0);
    return r;
}
}
