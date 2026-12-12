#pragma once
#include "gt403/allocator_families.hpp"
#include <algorithm>
namespace gt403::StringErrorConstructorsModel {
using namespace gt403::AllocatorFamiliesModel;
using Copy=std::array<U,3>;
using Length=std::array<U,2>;
struct StringState {State allocator;Bytes source=Bytes(33),empty=Bytes(32),terminal=Bytes(1),selector=Bytes(8);StringState(){allocator.handle.resize(40);}};
struct StringResult {std::vector<Event> events;std::vector<Copy> copies;std::vector<Length> lengths;};
inline StringResult Execute(StringState& s,U kind,U bias,U length,bool nullSource,U heap,bool reentrant,bool selector,U point,U sourceAt){
    if(kind>1||length>31||(nullSource&&(length||kind))||s.terminal.at(0)||Get(s.source,length,1)!=0||bool(Get(s.selector,0))!=selector)throw std::invalid_argument("domain");
    if(kind&&(s.source!=Bytes{78,47,65,0}||length!=3||sourceAt!=bias+0x187ae40))throw std::invalid_argument("literal");
    StringResult r;
    if(!nullSource){
        U n=0;while(n<s.source.size()&&s.source.at(n))++n;
        if(n!=length)throw std::invalid_argument("strlen domain");
        r.lengths.push_back({sourceAt,n});
    }
    const U sentinel=bias+32643200;
    U rep=sentinel;
    auto allocate=[&](U h,U size){
        auto a=AllocatorFamiliesModel::Execute(s.allocator,0,bias,size,size,4,0,0x40c00000,h,true,true,reentrant);
        r.events.insert(r.events.end(),a.events.begin(),a.events.end());return a.value;
    };
    if(length){
        rep=allocate(heap,length+25);const U off=rep-Heap;
        Put(s.allocator.payload,off,length);Put(s.allocator.payload,off+8,length);Put(s.allocator.payload,off+16,0,4);
        for(U i=0;i<length;++i)s.allocator.payload.at(off+24+i)=s.source.at(i);
        s.allocator.payload.at(off+24+length)=0;
        if(length>1)r.copies.push_back({rep+24,sourceAt,length});
    }
    const U content=allocate(heap+128,24),off=content-Heap;
    Put(s.allocator.payload,off,point);Put(s.allocator.payload,off+8,1,4);Put(s.allocator.payload,off+16,rep+24);
    // Temporary's retain then nonterminal release leaves the original
    // newly allocated COW representation with one owner (encoded count 0).
    Put(s.allocator.handle,8*kind,content);
    if(kind){Put(s.allocator.handle,0,0x7fffffff,4);Put(s.allocator.handle,16,0);Put(s.allocator.handle,24,0xffffffff,4);}
    return r;
}
}
