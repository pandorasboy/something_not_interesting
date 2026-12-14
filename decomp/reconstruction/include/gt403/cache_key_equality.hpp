#pragma once
#include <cstdint>
#include <string_view>
namespace gt403::CacheKeyEqualityModel {
inline unsigned char Upper(unsigned char c) noexcept {
 return c>='a'&&c<='z'?static_cast<unsigned char>(c-'a'+'A'):c;
}
inline bool Equal(std::string_view a,std::string_view b,std::uint32_t tagA,std::uint32_t tagB,bool tagged) noexcept {
 if(a.size()!=b.size())return false;
 for(std::size_t i=0;i<a.size();++i)
  if(Upper(static_cast<unsigned char>(a[i]))!=Upper(static_cast<unsigned char>(b[i])))return false;
 return !tagged||tagA==tagB;
}
}
