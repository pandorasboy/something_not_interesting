#pragma once
#include "gt403/vector_geometry.hpp"
#include <cfenv>
#include <cmath>
#include <cstdint>
#include <stdexcept>
#include <type_traits>

namespace gt403::geometry {

// Bounded semantic model for the six integer CL_Vec2 distance bodies.
// The native paths subtract 32-bit lanes, convert to binary32 (unsigned only
// for uint32_t), square each delta in binary32, add in binary32, widen to
// binary64, take FSQRT, add 0.5 and convert to W0. The admitted deltas are
// small enough to avoid integer wrap and to keep all binary32 operations
// exact. This does not claim class layout or the original ABI.
template<class T>
struct VectorIntegerDistanceModel {
    static_assert(std::is_same_v<T,std::int32_t> ||
                  std::is_same_v<T,std::uint32_t> ||
                  std::is_same_v<T,std::int16_t> ||
                  std::is_same_v<T,std::uint16_t> ||
                  std::is_same_v<T,std::uint8_t>);
    using Result=std::conditional_t<std::is_same_v<T,std::uint32_t>,
                                    std::uint32_t,std::int32_t>;

private:
    static std::int64_t signed_delta(T lhs,T rhs) {
        const auto delta=static_cast<std::int64_t>(lhs)-static_cast<std::int64_t>(rhs);
        if(delta < -46340 || delta > 46340)
            throw std::runtime_error("integer distance delta outside bounded range");
        return delta;
    }

    static std::uint32_t unsigned32_delta(T lhs,T rhs) {
        const auto delta=static_cast<std::uint32_t>(lhs)-static_cast<std::uint32_t>(rhs);
        if(delta>46340U)
            throw std::runtime_error("unsigned integer distance delta outside bounded range");
        return delta;
    }

    static void begin_operation() {
        if(std::fegetround()!=FE_TONEAREST ||
           std::feclearexcept(FE_ALL_EXCEPT)!=0)
            throw std::runtime_error("unsupported host FP environment");
    }

    static void end_operation(bool& inexact) {
        const int flags=std::fetestexcept(FE_ALL_EXCEPT);
        if(flags & ~FE_INEXACT)
            throw std::runtime_error("unsupported integer distance FP exception");
        inexact=inexact || ((flags&FE_INEXACT)!=0);
    }

public:
    static Result distance(const Vector2Value<T>& lhs,
                           const Vector2Value<T>& rhs,
                           bool& inexact) {
        std::int64_t dx=0,dy=0;
        if constexpr(std::is_same_v<T,std::uint32_t>) {
            dx=static_cast<std::int64_t>(unsigned32_delta(lhs.x,rhs.x));
            dy=static_cast<std::int64_t>(unsigned32_delta(lhs.y,rhs.y));
        } else {
            dx=signed_delta(lhs.x,rhs.x);
            dy=signed_delta(lhs.y,rhs.y);
        }

        begin_operation();
        volatile float fx=static_cast<float>(dx);
        volatile float fy=static_cast<float>(dy);
        volatile float xx=fx*fx;
        volatile float yy=fy*fy;
        volatile float sum=xx+yy;
        volatile double widened=static_cast<double>(sum);
        volatile double root=std::sqrt(widened);
        volatile double half=0.5;
        volatile double biased=root+half;
        const double result=biased;
        end_operation(inexact);
        if(!(std::isfinite(result) && result>=0.0 && result<46341.0))
            throw std::runtime_error("integer distance result outside bounded domain");
        return static_cast<Result>(result);
    }
};

} // namespace gt403::geometry
