#pragma once
#include <cstdint>
#include <string_view>
#include <vector>
#include <stdexcept>
namespace gt403::BoundedStringRelationsModel {
inline std::uint32_t Compare(std::string_view a,std::string_view b,unsigned op){
 int c=0;
 for(std::size_t i=0;i<a.size()&&i<b.size();++i){
  c=static_cast<unsigned char>(a[i])-static_cast<unsigned char>(b[i]);
  if(c)break;
 }
 if(!c)c=static_cast<int>(a.size())-static_cast<int>(b.size());
 switch(op){case 0:return c==0;case 1:return c!=0;case 2:return c<0;case 3:return c<=0;case 4:return c>0;case 5:return c>=0;case 6:return static_cast<std::uint32_t>(c);default:throw std::invalid_argument("relation");}
}
}
namespace gt403::OwnedPointerReleaseModel {
inline std::vector<std::uint64_t> Dispose(std::uint64_t owned){return owned?std::vector<std::uint64_t>{owned}:std::vector<std::uint64_t>{};}
}
