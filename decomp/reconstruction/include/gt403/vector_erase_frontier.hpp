#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::VectorEraseFrontierModel {
using U=std::uint64_t;
using Bytes=std::vector<U>;
using Event=std::array<U,6>;
struct Result{U returned;Bytes object,payload;std::vector<Event> events;};
inline void Put(Bytes& bytes,unsigned off,U x){for(unsigned i=0;i<8;++i)bytes.at(off+i)=(x>>(8*i))&255;}
inline Result Erase(bool single,U stride,U start,U cap,U used,U first,U last,U assign,U destroy,Bytes obj,Bytes payload){
    if(!stride||stride>512||first>last||last>used||used>cap||(single&&last!=first+1)||obj.size()!=32||payload.size()!=cap*stride)throw std::invalid_argument("domain");
    Result out{start+first*stride,obj,payload,{}};
    if(first==last)return out;
    for(U i=0;i<used-last;++i){
        U dst=(first+i)*stride,src=(last+i)*stride;
        for(U j=0;j<stride;++j)out.payload[dst+j]=out.payload[src+j];
        out.events.push_back({2,assign,start+dst,start+src,0,start+dst});
    }
    U keep=used-(last-first);
    Put(out.object,8,start+keep*stride);
    for(U i=keep;i<used;++i)out.events.push_back({4,destroy,0x800100,start+i*stride,0,0});
    return out;
}
}
