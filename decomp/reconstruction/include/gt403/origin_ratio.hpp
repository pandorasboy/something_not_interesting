#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::OriginRatioModel {
using Pair=std::array<std::uint32_t,2>;
inline std::uint32_t half(std::uint32_t raw,unsigned width,bool is_signed){
    const std::uint64_t mod=std::uint64_t(1)<<width;
    if(raw>=mod)throw std::domain_error("outside word domain");
    if(!is_signed)return raw/2;
    const auto n=raw&(mod>>1)?static_cast<std::int64_t>(raw)-static_cast<std::int64_t>(mod):static_cast<std::int64_t>(raw);
    return static_cast<std::uint32_t>(static_cast<std::uint64_t>(n/2)&(mod-1));
}
inline Pair origin(std::uint32_t selector,std::uint32_t w,std::uint32_t h,unsigned width,bool is_signed){
    const auto x=half(w,width,is_signed),y=half(h,width,is_signed);
    switch(selector){
        case 1:return {x,0};case 2:return {w,0};case 3:return {0,y};
        case 4:return {x,y};case 5:return {w,y};case 6:return {0,h};
        case 7:return {x,h};case 8:return {w,h};default:return {0,0};
    }
}
inline std::uint16_t scale(std::uint16_t n,std::uint32_t selector){
    if(selector>=1&&selector<=4)return static_cast<std::uint16_t>(n>>selector);
    if(selector==5)return static_cast<std::uint16_t>(static_cast<std::uint32_t>(n)*2U);
    return n;
}
// The native stores the first dimension before reading the second.
// Identical references therefore scale the same storage twice.
inline Pair texture_ratio(std::uint32_t selector,std::uint16_t w,std::uint16_t h,bool alias){
    w=scale(w,selector);
    h=scale(alias?w:h,selector);
    if(alias)w=h;
    if(!w)w=1;
    if(!h)h=1;
    return {w,h};
}
}
