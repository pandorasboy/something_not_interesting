#pragma once
#include <algorithm>
#include <cstdint>
#include <limits>
#include <stdexcept>
namespace gt403::VectorCapacityFamiliesModel {
using U=std::uint64_t;
inline U CheckLenNonthrowing(U begin,U end,U stride,U limit,U n){
 if(!stride||end<begin||end-begin>std::uint64_t(std::numeric_limits<std::int64_t>::max())||(end-begin)%stride)throw std::invalid_argument("interval");
 U size=(end-begin)/stride;
 if(size>limit||n>limit-size)throw std::invalid_argument("throwing path excluded");
 U len=size+std::max(size,n);
 return len<size||len>limit?limit:len;
}
}
