#pragma once
#include <array>
#include <atomic>
#include <cstdint>
#include <stdexcept>

namespace gt403::PrimitiveModel {
using Lanes=std::array<std::uint64_t,4>;
inline std::uint32_t dot(const Lanes& a,const Lanes& b,unsigned width,unsigned count,bool signed_first){
    if((width!=8&&width!=16&&width!=32)||count<2||count>4||(signed_first&&width!=16))
        throw std::invalid_argument("unsupported lane shape");
    const std::uint64_t mask=(std::uint64_t{1}<<width)-1;
    std::uint32_t sum=0;
    for(unsigned i=0;i<count;++i){
        auto x=a[i]&mask,y=b[i]&mask;
        std::uint64_t product=x*y;
        if(width==16){
            // Native SIMD computes low 16-bit products for its final two
            // lanes; only earlier scalar products use full-width values.
            if(i>=count-2)product&=0xffff;
            else if(signed_first){
                auto sx=static_cast<std::int64_t>(x)-(x&0x8000?65536:0);
                auto sy=static_cast<std::int64_t>(y)-(y&0x8000?65536:0);
                product=static_cast<std::uint64_t>(sx*sy);
            }
        }
        sum+=static_cast<std::uint32_t>(product);
    }
    return sum;
}
// Observed single-threaded exchange of an opaque 64-bit word, not pointer
// ownership or an assertion of the original multi-thread memory ordering.
inline std::uint64_t exchange(std::atomic<std::uint64_t>& value,std::uint64_t replacement){
    return value.exchange(replacement,std::memory_order_acq_rel);
}
}
