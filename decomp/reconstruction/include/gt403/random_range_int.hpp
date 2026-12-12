#pragma once
#include <cstdint>
#include <limits>
#include <stdexcept>
namespace gt403::RandomRangeIntModel {
inline std::int64_t Signed(std::uint32_t w){return w<=0x7fffffffU?std::int64_t(w):std::int64_t(w)-0x100000000LL;}
inline std::uint32_t RangeFromRandResponse(std::uint32_t lo,std::uint32_t hi,std::uint32_t response){
 auto a=Signed(lo),b=Signed(hi),d=b-a;
 if(response>0x7fffffffU||d<std::numeric_limits<std::int32_t>::min()||d>std::numeric_limits<std::int32_t>::max())throw std::invalid_argument("range domain");
 if(!d)return hi;
 auto value=a+std::int64_t(response)%d;
 if(value<std::numeric_limits<std::int32_t>::min()||value>std::numeric_limits<std::int32_t>::max())throw std::invalid_argument("result domain");
 return std::uint32_t(value);
}
}
