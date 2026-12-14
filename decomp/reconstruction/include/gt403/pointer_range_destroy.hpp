#pragma once
#include <array>
#include <cstdint>
#include <vector>
#include <stdexcept>
namespace gt403::PointerRangeDestroyModel {
using U=std::uint64_t;
using Event=std::array<U,6>;
inline std::vector<Event> Destroy(U stride,U first,U count,U allocator,U target){
    if(!stride||stride>512||count>64)throw std::invalid_argument("bounded range");
    std::vector<Event> out;
    for(U i=0;i<count;++i)out.push_back({4,target,allocator,first+i*stride,0,0});
    return out;
}
}
