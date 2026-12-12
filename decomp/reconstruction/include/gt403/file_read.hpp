#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::FileReadModel {
using Bytes=std::array<unsigned,32>;
using Source=std::array<unsigned,16>;
inline unsigned ReadFile(Bytes& dst,unsigned length,std::uint64_t handle,const Source& source,unsigned delivered){
 if(!length||length>source.size()||delivered>length||(!handle&&delivered))throw std::invalid_argument("read domain");
 if(!handle)return 0;
 for(unsigned i=0;i<delivered;++i)dst[i]=source[i];
 return delivered==length?1U:0U;
}
inline unsigned Load(Bytes& dst,unsigned length,std::uint64_t handle,const Source& source,unsigned delivered){
 ReadFile(dst,length,handle,source,delivered);return 1;
}
}
