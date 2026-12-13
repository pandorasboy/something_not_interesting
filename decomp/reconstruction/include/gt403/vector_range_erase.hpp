#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::VectorRangeEraseModel {
using U=std::uint64_t;
using Buffer=std::array<std::uint8_t,32>;
using Event=std::array<U,3>;
inline U load(const Buffer& b,unsigned off){U v=0;for(unsigned i=0;i<8;++i)v|=U(b[off+i])<<(i*8);return v;}
inline void store(Buffer& b,unsigned off,U v){for(unsigned i=0;i<8;++i)b[off+i]=static_cast<std::uint8_t>(v>>(i*8));}
inline std::vector<Event> Execute(Buffer& b,bool erase,U stride,U first,U end,U target){
    if(!stride||stride>4096||first>end||(end-first)%stride||(end-first)/stride>6)throw std::invalid_argument("bounded range");
    if(erase&&(end!=load(b,8)||first<load(b,0)||(first-load(b,0))%stride||end>load(b,16)))throw std::invalid_argument("vector range");
    std::vector<Event> out;
    for(U p=first;p<end;p+=stride)out.push_back({target,0x800100,p});
    if(erase)store(b,8,first);
    return out;
}
}
