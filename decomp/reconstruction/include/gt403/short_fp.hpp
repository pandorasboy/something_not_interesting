#pragma once
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
namespace gt403::ShortFpModel {
using W=std::uint32_t;using U=std::uint64_t;
inline float from_bits(W w){float f;std::memcpy(&f,&w,4);return f;}
inline W to_bits(float f){W w;std::memcpy(&w,&f,4);return w;}
// Finite bounded unsigned millisecond domain; literal is actual ELF data.
inline W ClockSteadyGetSecondsFromMilli(U milliseconds,W coefficient){
    const float rounded=static_cast<float>(milliseconds);
    const float seconds=rounded*from_bits(coefficient);
    if(!std::isfinite(seconds)||seconds<0||seconds>=4294967296.0f)
        throw std::invalid_argument("outside conversion domain");
    return static_cast<W>(seconds);
}
// Positive normal binary32 only. Original polynomial evaluation order,
// including scalar/lane fused operations, not the host logarithm.
inline W BxLog(W input,const std::array<W,9>& c){
    if(input<0x00800000u||input>=0x7f800000u)throw std::invalid_argument("log domain");
    const float mantissa=from_bits((input&0x807fffffu)|0x3f000000u);
    const bool low=mantissa<from_bits(c[0]);
    const float m=low?mantissa+mantissa:mantissa;
    const float delta=m-1.0f, ratio=delta/(m+1.0f);
    const float square=ratio*ratio, quartic=square*square;
    const float a0=std::fma(from_bits(c[2]),quartic,from_bits(c[4]));
    const float a1=std::fma(from_bits(c[3]),quartic,from_bits(c[5]));
    const float b0=std::fma(a0,quartic,from_bits(c[6]));
    const float b1=std::fma(a1,quartic,from_bits(c[7]));
    // s2 has already been overwritten by the half-square before MOV v4.s[0], v2.s[0].
    const float half=(delta*0.5f)*delta;
    const float d0=std::fma(b0,quartic,half);
    const float d1=std::fma(b1,quartic,from_bits(c[8]));
    const float poly=std::fma(square,d1,d0);
    const float remainder=std::fma(ratio,poly,delta-half);
    const int exponent=int((input>>23)&255)-(low?127:126);
    return to_bits(std::fma(static_cast<float>(exponent),from_bits(c[1]),remainder));
}
}
