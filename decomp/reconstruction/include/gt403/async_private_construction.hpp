#pragma once
#include "gt403/allocator_families.hpp"
namespace gt403::AsyncPrivateConstructionModel {
using namespace gt403::AllocatorFamiliesModel;
constexpr U Handle=0xb00100;
using Copy=std::array<U,3>;
using Length=std::array<U,2>;
struct State {Bytes globals=Bytes(32),counter=Bytes(80),node=Bytes(64),payload=Bytes(768),handle=Bytes(192),source=Bytes(4),empty=Bytes(32),terminal=Bytes(1),selector=Bytes(8);};
struct Result {std::vector<Event> events,pthread;std::vector<Copy> copies;std::vector<Length> lengths;};
inline Result Execute(State& s,U kind,U bias,U description,U heap,bool reentrant,bool selector,U stringPoint,U privatePoint,U basePoint,U attr,U opaque){
    if(kind>1||heap<Heap||heap+384+24+176>Heap+768||s.source!=Bytes{78,47,65,0}||s.terminal.at(0)||bool(Get(s.selector,0))!=selector)throw std::invalid_argument("domain");
    if(Get(s.globals,24)!=Counter||Get(s.counter,56)!=Node||Get(s.counter,36,1)!=U(reentrant)||Get(s.node,32,4)!=0x40c00000)throw std::invalid_argument("accounting");
    Result r;
    auto store=[&](U address,U value,U n=8){
        if(address>=Heap&&address+n<=Heap+s.payload.size())Put(s.payload,address-Heap,value,n);
        else if(address>=Handle&&address+n<=Handle+s.handle.size())Put(s.handle,address-Handle,value,n);
        else throw std::invalid_argument("store");
    };
    auto allocate=[&](U h,U n){
        if(h%4||h<Heap||h+n+28>Heap+s.payload.size())throw std::invalid_argument("allocation");
        r.events.insert(r.events.end(),{{1,bias+0x1f20068,0,0,0},{2,n+28,0,0,h},{3,h,0,24,h},{5,bias+0x1f20068,0,0,0}});
        store(h,h);store(h+8,n+28,4);store(h+12,4,4);store(h+16,0x40c00000,4);store(h+20,0,4);
        Put(s.globals,0,Get(s.globals,0)+1);Put(s.globals,8,Get(s.globals,8)+1);Put(s.globals,16,Get(s.globals,16)+n);
        if(reentrant)Put(s.counter,32,Get(s.counter,32,4)+n+4,4);
        else{Put(s.counter,36,0,1);Put(s.node,40,Get(s.node,40)+n);}
        return h+24;
    };
    U p=Handle;
    if(kind){p=allocate(heap+384,176);store(Handle,basePoint);store(Handle+8,p);}
    store(p,privatePoint);store(p+8,kind,4);store(p+16,description);store(p+24,0);store(p+32,0);
    // Construct ErrorDetails from the exact four-byte image literal.
    const U rep=allocate(heap,28);store(rep,3);store(rep+8,3);store(rep+16,0,4);
    for(U i=0;i<4;++i)store(rep+24+i,s.source.at(i),1);
    r.lengths.push_back({bias+0x187ae40,3});r.copies.push_back({rep+24,bias+0x187ae40,3});
    const U content=allocate(heap+128,24);store(content,stringPoint);store(content+8,1,4);store(content+16,rep+24);
    store(p+0x28,0x7fffffff,4);store(p+0x30,content);store(p+0x38,0);store(p+0x40,0xffffffff,4);
    const U mutex=allocate(heap+256,56);
    store(mutex+4,opaque,4);store(mutex+48,bias+0x187df08);
    r.pthread={{1,attr,0,attr,0},{2,attr,1,attr,1},{3,mutex+4,attr,mutex+4,opaque}};
    store(p+0x48,mutex);
    for(U off:{0x50,0x58,0x60,0x68})store(p+off,0);
    store(p+0x70,0,1);store(p+0x80,0,4);store(p+0x88,0);store(p+0x90,p+0x80);store(p+0x98,p+0x80);store(p+0xa0,0);store(p+0xa8,0,1);
    return r;
}
}
