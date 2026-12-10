#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <stdexcept>
#include <type_traits>
namespace gt403::ScheduledSwitchModel {
using Pair=std::array<std::uint64_t,2>;
template<class T> std::uint64_t half(std::uint64_t raw){
    using U=std::conditional_t<sizeof(T)==4,std::uint32_t,std::uint64_t>;
    U b=static_cast<U>(raw);T x;
    std::memcpy(&x,&b,sizeof(x));
    if(!(std::isnormal(x)||x==T(0)))throw std::domain_error("ordinary FP required");
    volatile T tmp=x*T(.5);T y=tmp;
    if(!(std::isnormal(y)||y==T(0)))throw std::domain_error("ordinary FP result required");
    std::memcpy(&b,&y,sizeof(y));return b;
}
template<class T> Pair origin(std::uint32_t sel,std::uint64_t w,std::uint64_t h){
    switch(sel){
        case 1:return {half<T>(w),0};case 2:return {w,0};case 3:return {0,half<T>(h)};
        case 4:return {half<T>(w),half<T>(h)};case 5:return {w,half<T>(h)};case 6:return {0,h};
        case 7:return {half<T>(w),h};case 8:return {w,h};default:return {0,0};
    }
}
inline Pair alignment_offset(std::uint32_t sel,std::uint64_t w,std::uint64_t h){
    switch(sel){
        case 1:return {half<float>(w),half<float>(h)};case 2:return {half<float>(w),h};
        case 3:return {w,0};case 4:return {0,h};case 5:return {half<float>(w),0};
        case 6:return {0,half<float>(h)};case 7:return {w,h};case 8:return {w,half<float>(h)};
        default:return {0,0};
    }
}
inline bool short_root(std::uint32_t id){
    const auto k=id-8624U;return k<=90U&&k%6U==0;
}
inline bool mature_root(std::uint32_t id){
    const auto k=id-8626U;
    return (k<=90U&&k%6U==0)||id==9674U||id==9676U||id==9678U;
}
inline bool particle_aim(std::uint32_t id){
    switch(id){
        case 10:case 21:case 43:case 52:case 55:case 57:case 60:case 61:case 63:case 68:
        case 89:case 94:case 100:case 103:case 109:case 110:case 115:case 122:case 128:case 134:
        case 137:case 143:case 154:case 155:case 156:case 163:case 174:case 175:case 182:case 184:
        case 186:case 187:case 188:case 190:case 237:case 241:case 242:case 260:case 290:case 299:case 333:
            return true;
        default:return false;
    }
}
}
