#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::DequePopFront {
using U=std::uint64_t;
using Event=std::array<U,4>;
struct Result{std::array<U,10> layout;std::vector<Event> events;};
inline Result Pop(unsigned stride,unsigned lo,const std::vector<U>& map,std::array<U,10> obj) {
    if(!stride||stride>512||lo+1>=map.size())throw std::invalid_argument("domain");
    U count=512/stride,block=count*stride;
    if(obj[2]!=obj[3]+block-stride||obj[3]!=map[lo]||obj[5]!=obj[0]+8*lo)throw std::invalid_argument("not last element");
    std::vector<Event> events{{0,0x800100,obj[2],0},{1,0x800100,obj[3],count}};
    obj[2]=obj[3]=map[lo+1];obj[4]=obj[3]+block;obj[5]+=8;
    return {obj,events};
}
}
