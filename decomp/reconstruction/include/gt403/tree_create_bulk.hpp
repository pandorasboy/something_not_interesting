#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::TreeCreateBulkModel {
using U=std::uint64_t;
using Bytes=std::vector<std::uint8_t>;
using Event=std::array<U,5>;
struct Result{U value;std::vector<Event> events;};
inline Result Execute(Bytes& node,const Bytes& source,bool standalone,U addr,U allocate,U copy){
    const U size=source.size();
    if(!size||size>1024||node.size()!=size+64||standalone==bool(allocate))throw std::invalid_argument("fixture");
    Result r{standalone?0:addr,{}};
    if(!standalone)r.events.push_back({0,allocate,0x800100,1,addr});
    if(copy)r.events.push_back({1,copy,addr+32,0xc00100,size});
    std::copy(source.begin(),source.end(),node.begin()+32);
    return r;
}
}
