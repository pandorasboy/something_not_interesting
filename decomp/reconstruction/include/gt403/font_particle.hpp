#pragma once
#include <cfenv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>

namespace gt403::font_particle {
// Explicit byte-addressed successful-access interface. Offsets below are
// observed in exact native bodies; neither object extent nor ABI is inferred.
struct Memory {
    virtual ~Memory()=default;
    virtual std::uint32_t load(unsigned offset,unsigned bytes)=0;
    virtual void store(unsigned offset,unsigned bytes,std::uint32_t value)=0;
};
static_assert(sizeof(float)==4&&std::numeric_limits<float>::is_iec559,"binary32 required");
inline float float_value(std::uint32_t bits) {
    float x;std::memcpy(&x,&bits,4);
    if(!(std::isnormal(x)||x==0))throw std::runtime_error("outside guarded FP domain");
    return x;
}
inline std::uint32_t float_bits(float x) {
    if(!(std::isnormal(x)||x==0))throw std::runtime_error("outside guarded FP result domain");
    std::uint32_t bits;std::memcpy(&bits,&x,4);return bits;
}
inline void fp_begin() {
    if(std::fegetround()!=FE_TONEAREST||std::feclearexcept(FE_ALL_EXCEPT))
        throw std::runtime_error("unsupported host FP environment");
}
inline void fp_end(std::uint32_t& status) {
    const auto flags=std::fetestexcept(FE_ALL_EXCEPT);
    if(flags&~FE_INEXACT)throw std::runtime_error("outside guarded FP exception domain");
    if(flags&FE_INEXACT)status|=16;
}
inline float int_float(std::uint32_t word,std::uint32_t& status) {
    std::int32_t signed_word;std::memcpy(&signed_word,&word,4);
    volatile std::int32_t input=signed_word;
    fp_begin();volatile float output=static_cast<float>(input);fp_end(status);
    return float_value(float_bits(output));
}
inline float subtract(float a,float b,std::uint32_t& status) {
    volatile float x=a,y=b;
    fp_begin();volatile float z=x-y;fp_end(status);
    return float_value(float_bits(z));
}
inline float multiply(float a,float b,std::uint32_t& status) {
    volatile float x=a,y=b;
    fp_begin();volatile float z=x*y;fp_end(status);
    return float_value(float_bits(z));
}
inline std::uint32_t truncate_signed(float x,std::uint32_t& status) {
    const long double t=std::trunc(static_cast<long double>(x));
    if(t< -2147483648.0L||t>=2147483648.0L)throw std::runtime_error("outside signed conversion domain");
    if(t!=static_cast<long double>(x))status|=16;
    return static_cast<std::uint32_t>(static_cast<std::int32_t>(t));
}
struct RTFontModel {
    static float GetLineHeight(Memory& object,float scale,std::uint32_t& status) {
        const auto half=object.load(18,2);
        const auto signed_word=(half&0x8000U)?half|0xffff0000U:half;
        return multiply(int_float(signed_word,status),scale,status);
    }
};
struct ParticleModel {
    // All field names are evidence-relative: the original member names
    // and object layout have not been established.
    static std::uint32_t scaled_field(Memory& object,float fraction,std::uint32_t& status) {
        const auto integer=object.load(44,4);
        const auto factor=subtract(1.0f,fraction,status);
        const auto converted=int_float(integer,status);
        return truncate_signed(multiply(factor,converted,status),status);
    }
    static void sizing1(Memory& object,float first,float fraction,std::uint32_t& status) {
        object.store(76,4,float_bits(first));
        object.store(68,1,1);
        const auto source=object.load(28,4);
        const auto scaled=scaled_field(object,fraction,status);
        object.store(72,4,source);
        object.store(96,4,scaled);
        object.store(108,4,float_bits(fraction));
    }
    static void sizing2(Memory& object,float first,float second,float fraction,std::uint32_t& status) {
        object.store(72,4,float_bits(first));
        object.store(76,4,float_bits(second));
        const auto scaled=scaled_field(object,fraction,status);
        object.store(68,1,1);
        object.store(96,4,scaled);
        object.store(108,4,float_bits(fraction));
    }
    static void sizing3(Memory& object,float first,float fraction,std::uint32_t& status) {
        object.store(72,4,float_bits(first));
        const auto scaled=scaled_field(object,fraction,status);
        object.store(68,1,2);
        object.store(96,4,scaled);
        object.store(108,4,float_bits(fraction));
    }
    static void rotating1(Memory& object,float first,float fraction,std::uint32_t& status) {
        object.store(84,4,float_bits(first));
        const auto scaled=scaled_field(object,fraction,status);
        object.store(80,1,1);
        object.store(100,4,scaled);
        object.store(112,4,float_bits(fraction));
    }
    static void rotating2(Memory& object,float first,float fraction,std::uint32_t& status) {
        object.store(84,4,float_bits(first));
        object.store(80,1,2);
        const auto source=object.load(32,4);
        const auto scaled=scaled_field(object,fraction,status);
        object.store(88,4,source);
        object.store(100,4,scaled);
        object.store(112,4,float_bits(fraction));
    }
};
}
