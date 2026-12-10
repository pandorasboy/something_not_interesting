#pragma once
#include "gt403/vector_geometry.hpp"
#include <cfenv>
#include <cmath>
#include <stdexcept>
#include <type_traits>

namespace gt403::geometry {

// Finite-only in-place CL_Vec2 normalization semantics for float and double.
// The native bodies square both components, add, FSQRT, skip division when
// the magnitude is zero, otherwise divide both components by that magnitude.
// NaN-only external sqrt fallback and ABI/layout claims are excluded.
template<class T>
struct VectorNormalizeModel {
    static_assert(std::is_same_v<T,float> || std::is_same_v<T,double>);

private:
    static void begin_operation() {
        if(std::fegetround()!=FE_TONEAREST ||
           std::feclearexcept(FE_ALL_EXCEPT)!=0)
            throw std::runtime_error("unsupported host FP environment");
    }

    static void end_operation(bool& inexact) {
        const int flags=std::fetestexcept(FE_ALL_EXCEPT);
        if(flags & ~FE_INEXACT)
            throw std::runtime_error("unsupported normalize FP exception");
        inexact=inexact || ((flags&FE_INEXACT)!=0);
    }

public:
    static Vector2Value<T> normalize(const Vector2Value<T>& input,bool& inexact) {
        if(!((std::isnormal(input.x)||input.x==T(0)) &&
             (std::isnormal(input.y)||input.y==T(0))))
            throw std::runtime_error("normalize input outside finite normal/signed-zero domain");
        begin_operation();
        volatile T xx=input.x*input.x;
        volatile T yy=input.y*input.y;
        volatile T sum=xx+yy;
        volatile T magnitude=std::sqrt(sum);
        const T length=magnitude;
        Vector2Value<T> result=input;
        if(length!=T(0)) {
            volatile T nx=input.x/length;
            volatile T ny=input.y/length;
            result={nx,ny};
        }
        end_operation(inexact);
        if(!((std::isnormal(result.x)||result.x==T(0)) &&
             (std::isnormal(result.y)||result.y==T(0))))
            throw std::runtime_error("normalize output outside finite normal/signed-zero domain");
        return result;
    }
};

} // namespace gt403::geometry
