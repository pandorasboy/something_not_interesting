#pragma once
#include "gt403/vector_geometry.hpp"
#include <cfenv>
#include <cmath>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <type_traits>

namespace gt403::geometry {

// Bounded byte/short in-place normalize semantics. The char and unsigned-char
// native bodies both use LDRB, so both are represented by uint8_t. Signed
// short uses sign-extending loads; unsigned short uses zero-extending loads.
template<class T>
struct VectorSmallIntegerNormalizeModel {
    static_assert(std::is_same_v<T,std::int16_t> ||
                  std::is_same_v<T,std::uint16_t> ||
                  std::is_same_v<T,std::uint8_t>);

private:
    static std::int64_t lane_value(T value) {
        if constexpr(std::is_same_v<T,std::uint16_t> ||
                     std::is_same_v<T,std::uint8_t>) {
            return static_cast<std::int64_t>(static_cast<std::uint64_t>(value));
        } else {
            return static_cast<std::int64_t>(value);
        }
    }

    static void begin_operation() {
        if(std::fegetround()!=FE_TONEAREST ||
           std::feclearexcept(FE_ALL_EXCEPT)!=0)
            throw std::runtime_error("unsupported host FP environment");
    }

    static void end_operation(bool& inexact) {
        const int flags=std::fetestexcept(FE_ALL_EXCEPT);
        if(flags & ~FE_INEXACT)
            throw std::runtime_error("unsupported small integer normalize FP exception");
        inexact=inexact || ((flags&FE_INEXACT)!=0);
    }

public:
    static Vector2Value<T> normalize(const Vector2Value<T>& input,bool& inexact) {
        const std::int64_t x=lane_value(input.x);
        const std::int64_t y=lane_value(input.y);
        const std::int64_t sum=x*x+y*y;
        if(sum<0 || sum>std::numeric_limits<std::int32_t>::max() || sum>(1<<24))
            throw std::runtime_error("small integer normalize square/sum outside exact domain");

        begin_operation();
        volatile std::int32_t signed_sum=static_cast<std::int32_t>(sum);
        volatile float single=static_cast<float>(signed_sum);
        volatile double widened=static_cast<double>(single);
        volatile double root=std::sqrt(widened);
        volatile double half=0.5;
        volatile double biased=root+half;
        const double magnitude=biased;
        end_operation(inexact);
        if(!(std::isfinite(magnitude) && magnitude>=0.0 && magnitude<46341.0))
            throw std::runtime_error("small integer normalize divisor outside bounded domain");
        const auto divisor=static_cast<std::int32_t>(magnitude);
        if(divisor==0)return input;
        if constexpr(std::is_same_v<T,std::uint16_t> ||
                     std::is_same_v<T,std::uint8_t>) {
            const auto unsigned_divisor=static_cast<std::uint32_t>(divisor);
            return {static_cast<T>(static_cast<std::uint32_t>(input.x)/unsigned_divisor),
                    static_cast<T>(static_cast<std::uint32_t>(input.y)/unsigned_divisor)};
        } else {
            return {static_cast<T>(static_cast<std::int32_t>(input.x)/divisor),
                    static_cast<T>(static_cast<std::int32_t>(input.y)/divisor)};
        }
    }
};

} // namespace gt403::geometry
