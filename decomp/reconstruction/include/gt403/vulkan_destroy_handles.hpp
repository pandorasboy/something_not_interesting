#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::VulkanDestroyHandlesModel {
using U=std::uint64_t;
using Bytes=std::array<U,32>;
struct Dispatch{bool called;std::array<U,3> args;};
inline Dispatch Destroy(Bytes& handle,U device,U allocator){
 U h=0;for(unsigned i=0;i<8;++i){if(handle[i]>255)throw std::invalid_argument("byte");h|=handle[i]<<(8*i);}
 if(!h)return {false,{}};
 for(unsigned i=0;i<8;++i)handle[i]=0;
 return {true,{device,h,allocator}};
}
}
