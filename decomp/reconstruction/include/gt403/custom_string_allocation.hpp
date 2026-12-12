#pragma once
#include "gt403/allocator_families.hpp"
#include <algorithm>
namespace gt403::CustomStringAllocationModel {
using namespace gt403::AllocatorFamiliesModel;
constexpr U Source=0xd00100, Sentinel=32643200;
using Copy=std::array<U,3>;
using Length=std::array<U,2>;
struct StringState {State allocator;Bytes source=Bytes(33),empty=Bytes(32),terminal=Bytes(1);};
struct StringResult {U value=0;std::vector<Event> events;std::vector<Copy> copies;std::vector<Length> lengths;};
inline StringResult Execute(StringState& s,U kind,U bias,U length,U old,U capacity,U heap,bool reentrant){
    if(kind>5||length>31||capacity>39||s.terminal.at(0)||Get(s.source,length,1)!=0)throw std::invalid_argument("domain");
    U c=length;if(kind==0&&old<c&&c<2*old)c=2*old;
    if(kind==1||kind==2)c=std::max<U>(1,length)+4;
    if(c!=capacity)throw std::invalid_argument("capacity");
    const U ptr=(heap+24+3)&~U(3),off=ptr-Heap,sent=bias+Sentinel;
    StringResult r;
    const bool alloc=kind==0||(kind>=3&&length);
    if(alloc||kind==1){
        auto a=AllocatorFamiliesModel::Execute(s.allocator,alloc?0:3,bias,c+25,c+25,4,0,0x40c00000,heap,alloc,true,reentrant);
        r.events=a.events;
        if(alloc){
            if(a.value!=ptr)throw std::invalid_argument("allocator pointer");
            Put(s.allocator.payload,off+8,c);Put(s.allocator.payload,off+16,0,4);
        }
    }
    if((kind==2&&length>1)||(kind>=3&&length)){
        if(kind>=3){
            for(U i=0;i<length;++i)s.allocator.payload.at(off+24+i)=s.source.at(i);
            if(length>1)r.copies.push_back({ptr+24,Source,length});
        }
        Put(s.allocator.payload,off,length);Put(s.allocator.payload,off+16,0,4);
        s.allocator.payload.at(off+24+length)=0;
    }
    if(kind==0)r.value=ptr;
    if(kind==3||kind==4)r.value=length?ptr+24:sent+24;
    if(kind==5){
        U n=0;while(n<s.source.size()&&s.source.at(n))++n;
        if(n!=length)throw std::invalid_argument("strlen domain");
        r.lengths.push_back({Source,n});
        Put(s.allocator.handle,0,length?ptr+24:sent+24);
    }
    return r;
}
}
