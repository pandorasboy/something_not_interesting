#pragma once
#include <array>
#include <cstdint>
#include <algorithm>
#include <stdexcept>
namespace gt403::BoostTrackedSlotModel {
using U=std::uint64_t;
template<size_t N> using Bytes=std::array<std::uint8_t,N>;
template<size_t N> inline U Get(const Bytes<N>& a,size_t off,size_t width){U v=0;for(size_t i=0;i<width;++i)v|=U(a.at(off+i))<<(8*i);return v;}
template<size_t N> inline void Put(Bytes<N>& a,size_t off,U v,size_t width){for(size_t i=0;i<width;++i)a.at(off+i)=std::uint8_t(v>>(8*i));}
inline unsigned Construct(Bytes<64>& obj,const Bytes<24>& source,const Bytes<32>& tracked,Bytes<32>& control,Bytes<24>& node,U tag,U track,U ctrl,U heap){
    if(!(tag&1))throw std::invalid_argument("inline tag");
    std::fill_n(obj.begin(),24,0);Put(obj,24,tag,8);std::copy(source.begin(),source.end(),obj.begin()+32);
    U bound=Get(source,16,8);
    if(!bound)return 0;
    if(bound!=track||!heap)throw std::invalid_argument("track storage");
    Put(obj,0,heap,8);Put(obj,8,heap+24,8);Put(obj,16,heap+24,8);
    Put(node,0,0,4);std::copy_n(tracked.begin()+8,16,node.begin()+8);
    U c=Get(tracked,16,8);
    if(c){U count=Get(control,12,4);if(c!=ctrl||!count||count>=0x7fffffff)throw std::invalid_argument("weak count");Put(control,12,count+1,4);}
    return 1;
}
}
