#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::RenderSnapshotAdapters {
using U=std::uint64_t;
struct Classification{U value,calls;};
inline Classification Classify(bool external,bool check,unsigned first,unsigned secondary,unsigned face,
                               unsigned flags,unsigned sleep,unsigned gate){
    U calls=external?1:0;
    bool matched=first==0x23b0;
    if(!matched){calls+=external;matched=first==0x23b2;}
    if(!matched||(flags&1)||sleep||(check&&!gate))return {0,calls};
    ++calls; if(!external)--calls;
    if(secondary==0x10a4)return {0,calls};
    calls+=external;
    if(secondary==0x10c0)return {0,calls};
    calls+=external;
    return {face!=0x2740,calls};
}
inline std::array<U,3> Append(std::array<U,12>& values,U base,unsigned count,unsigned cap,U ptr){
    if(count>=cap||cap>values.size())throw std::invalid_argument("preallocated domain");
    values.at(count)=ptr;
    return {base,base+8*(count+1),base+8*cap};
}
}
