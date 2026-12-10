#pragma once
#include "gt403/vector_geometry.hpp"
#include <cfenv>
#include <cmath>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <type_traits>

namespace gt403::geometry {

// Bounded integer-vector length semantics for the six exact CL_Vec2 bodies.
// The native code performs 32-bit MUL/MADD, converts the 32-bit sum to float,
// widens to double, takes FSQRT, adds 0.5, then FCVTMS/FCVTMU to W0.
// Inputs are constrained so the 32-bit square/sum does not overflow and the
// single-precision conversion is exact. char is deliberately represented as
// uint8_t because the native bodies use LDRB, not sign-extending loads.
template<class T>
struct VectorIntegerGeometryModel {
    static_assert(std::is_same_v<T,std::int32_t> ||
                  std::is_same_v<T,std::uint32_t> ||
                  std::is_same_v<T,std::int16_t> ||
                  std::is_same_v<T,std::uint16_t> ||
                  std::is_same_v<T,std::uint8_t>);

private:
    static std::int64_t lane_value(T value) {
        if constexpr(std::is_same_v<T,std::uint32_t> ||
                     std::is_same_v<T,std::uint16_t> ||
                     std::is_same_v<T,std::uint8_t>) {
            const auto wide=static_cast<std::uint64_t>(value);
            if(wide>46340U)
                throw std::runtime_error("integer geometry input outside bounded range");
            return static_cast<std::int64_t>(wide);
        } else {
            const auto wide=static_cast<std::int64_t>(value);
            if(wide < -46340 || wide > 46340)
                throw std::runtime_error("integer geometry input outside bounded range");
            return wide;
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
            throw std::runtime_error("unsupported integer geometry FP exception");
        inexact=inexact || ((flags&FE_INEXACT)!=0);
    }

public:
    static std::int32_t length(const Vector2Value<T>& value,bool& inexact) {
        const std::int64_t x=lane_value(value.x);
        const std::int64_t y=lane_value(value.y);
        const std::int64_t sum=x*x+y*y;
        if(sum<0 || sum>std::numeric_limits<std::int32_t>::max() ||
           sum>(1<<24))
            throw std::runtime_error("integer geometry square/sum outside exact domain");

        begin_operation();
        volatile std::int32_t signed_sum=static_cast<std::int32_t>(sum);
        volatile float single=static_cast<float>(signed_sum);
        volatile double widened=static_cast<double>(single);
        volatile double root=std::sqrt(widened);
        volatile double half=0.5;
        volatile double biased=root+half;
        const double result=biased;
        end_operation(inexact);
        if(!(std::isfinite(result) && result>=0.0 &&
             result<static_cast<double>(std::numeric_limits<std::int32_t>::max())))
            throw std::runtime_error("integer geometry result outside bounded domain");
        return static_cast<std::int32_t>(result);
    }
};

} // namespace gt403::geometry
