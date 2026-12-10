#pragma once
#include <cstdint>
#include <stdexcept>
namespace gt403::RelationalQueryModel {
inline std::uint64_t mask(unsigned width){
    if(width!=8&&width!=16&&width!=32&&width!=64)throw std::invalid_argument("width");
    return width==64?UINT64_MAX:(std::uint64_t{1}<<width)-1;
}
inline unsigned comparison_flags(std::uint64_t a,std::uint64_t b,unsigned width){
    auto m=mask(width),sign=std::uint64_t{1}<<(width-1);a&=m;b&=m;
    auto diff=(a-b)&m;
    return (diff&sign?8:0)|(diff==0?4:0)|(a>=b?2:0)|((a^b)&(a^diff)&sign?1:0);
}
inline bool word_relation(std::uint64_t a,std::uint64_t b,unsigned width,unsigned cond){
    auto f=comparison_flags(a,b,width);
    const bool n=f&8,z=f&4,c=f&2,v=f&1;
    bool truth=false;
    switch(cond/2){
    case 0:truth=z;break;case 1:truth=c;break;case 2:truth=n;break;
    case 3:truth=v;break;case 4:truth=c&&!z;break;case 5:truth=n==v;break;
    case 6:truth=!z&&n==v;break;default:throw std::invalid_argument("condition");
    }
    if(cond&1)truth=!truth;
    return !truth;
}
inline std::uint64_t nullable_field(std::uint64_t address,std::uint64_t value,unsigned width,std::uint64_t fallback){
    return address?(value&mask(width)):fallback;
}
}
