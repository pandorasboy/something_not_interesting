#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::VectorCopyBulkModel {
using U=std::uint64_t;
using Bytes=std::vector<std::uint8_t>;
using Event=std::array<U,7>;
inline U get(const Bytes& b,unsigned o){U v=0;for(unsigned i=0;i<8;++i)v|=U(b.at(o+i))<<(i*8);return v;}
inline void put(Bytes& b,unsigned o,U v){for(unsigned i=0;i<8;++i)b.at(o+i)=std::uint8_t(v>>(i*8));}
inline std::vector<Event> Execute(unsigned kind,unsigned stride,unsigned n,Bytes& obj,const Bytes& source,const Bytes& payload,Bytes& dst,U addr,U allocate,U copy){
    if(kind>3||!stride||stride>1024||n>7)throw std::invalid_argument("domain");
    if(kind==0){const U b=get(source,0),e=get(source,8);if(e<b||(e-b)%stride||(e-b)/stride!=n)throw std::invalid_argument("range");}
    U p=n&&kind!=3?addr:0;
    put(obj,0,p);put(obj,8,kind==0?p+n*stride:p);put(obj,16,kind==3?0:p+n*stride);
    std::vector<Event> events;
    if(kind!=3)events.push_back({0,allocate,0x800100,n,0,0,p});
    if(kind==0){
        if(payload.size()<n*stride||dst.size()<n*stride)throw std::invalid_argument("snapshot");
        std::copy_n(payload.begin(),n*stride,dst.begin());
        events.push_back({1,copy,get(source,0),get(source,8),p,0x800100,p+n*stride});
    }
    return events;
}
}
