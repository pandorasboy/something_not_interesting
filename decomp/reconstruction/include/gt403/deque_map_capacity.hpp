#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::DequeMapCapacity {
using U=std::uint64_t;
using Event=std::array<U,5>;
struct Result{std::array<U,10> layout;std::vector<U> oldmap,fresh;std::vector<Event> events;};
inline Result Recenter(bool force,unsigned stride,unsigned first,unsigned last,unsigned added,bool front,
                      std::array<U,10> obj,std::vector<U> oldmap,std::vector<U> fresh,U freshBase){
    if(!stride||stride>512||first>last||last>=oldmap.size()||added>16||oldmap.size()!=obj[1]||fresh.size()!=64)
        throw std::invalid_argument("domain");
    std::vector<Event> ev;
    if(!force&&added<oldmap.size()-last)return {obj,oldmap,fresh,ev};
    const U count=last-first+1,total=count+added,oldbase=obj[0];
    const bool grow=oldmap.size()<=2*total;
    const U capacity=grow?oldmap.size()+std::max<U>(oldmap.size(),added)+2:oldmap.size();
    const U index=(capacity-total)/2+(front?added:0),base=grow?freshBase:oldbase;
    if(index+count>capacity||capacity>fresh.size())throw std::invalid_argument("capacity");
    const auto source=oldbase+8*first,end=oldbase+8*(last+1),dest=base+8*index;
    std::vector<U> payload(oldmap.begin()+first,oldmap.begin()+last+1);
    if(grow){
        ev.push_back({2,0x800100,capacity,0,freshBase});
        std::copy(payload.begin(),payload.end(),fresh.begin()+index);
        ev.push_back({0,source,end,dest,dest+count*8});
        ev.push_back({3,0x800100,oldbase,oldmap.size(),0});
        obj[0]=base;obj[1]=capacity;
    }else{
        std::copy(payload.begin(),payload.end(),oldmap.begin()+index);
        if(index<first)ev.push_back({0,source,end,dest,dest+count*8});
        else ev.push_back({1,source,end,dest+count*8,dest});
    }
    const U block=(stride<512?512/stride:1)*stride;
    obj[3]=payload.front();obj[4]=payload.front()+block;obj[5]=dest;
    obj[7]=payload.back();obj[8]=payload.back()+block;obj[9]=dest+8*(count-1);
    return {obj,oldmap,fresh,ev};
}
}
