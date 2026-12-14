#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::DequeNodeLifecycle {
using U=std::uint64_t;
using Event=std::array<U,5>;
struct Result{U result;std::array<U,10> layout;std::vector<U> map;std::vector<Event> events;};
inline Result Apply(unsigned kind,unsigned stride,unsigned lo,unsigned hi,U n,bool present,
                    std::array<U,10> obj,std::vector<U> map,const std::vector<U>& fresh){
    constexpr U receiver=0x800100,mapBase=0x900100,newBase=0xa00100,sp=0xb08000;
    if(kind>4||lo>hi||hi>map.size()||fresh.size()!=map.size()||map.size()!=12||stride>512||(kind>=2&&!stride))
        throw std::invalid_argument("domain");
    const U block=stride?(stride<512?512/stride:1):0;
    Result out{0,obj,map,{}};
    if(kind==0){out.result=newBase;out.events.push_back({2,sp-8,n,0,newBase});}
    else if(kind==1)out.events.push_back({3,sp-8,mapBase,n,0});
    else if(kind==2){
        for(unsigned i=lo;i<hi;++i){out.map[i]=fresh[i];out.events.push_back({0,receiver,block,0,fresh[i]});}
    }else if(kind==3||present){
        for(unsigned i=lo;i<hi;++i)out.events.push_back({1,receiver,map[i],block,0});
        if(kind==4)out.events.push_back({3,sp-0x28,mapBase,map.size(),0});
    }
    return out;
}
}
