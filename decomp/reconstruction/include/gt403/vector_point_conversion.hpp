#pragma once
#include "gt403/vector_geometry.hpp"
#include <cmath>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <type_traits>

namespace gt403::geometry {

// Shared semantics for the CL_Vec2 integer constructors from CL_Pointx.
// The native code adds 0.5 in the source precision, then uses FCVTMS or
// FCVTMU (round toward -infinity) and stores the low destination-width bits.
// This model admits only finite normal/signed-zero source and biased values
// whose floored result is representable in the destination type.
template<class Out,class In>
struct VectorPointConversionModel {
    static_assert(std::is_integral_v<Out>);
    static_assert(std::is_same_v<In,float> || std::is_same_v<In,double>);

private:
    static void require_value(In value) {
        if(!(std::isnormal(value) || value==In(0)))
            throw std::runtime_error("outside guarded point-conversion FP domain");
    }

    static void begin_operation() {
        if(std::fegetround()!=FE_TONEAREST ||
           std::feclearexcept(FE_ALL_EXCEPT)!=0)
            throw std::runtime_error("unsupported host FP environment");
    }

    static void end_operation(bool& inexact) {
        const int flags=std::fetestexcept(FE_ALL_EXCEPT);
        if(flags & ~FE_INEXACT)
            throw std::runtime_error("unsupported FP exception");
        inexact=inexact || ((flags&FE_INEXACT)!=0);
    }

    static Out convert_one(In value,bool& inexact) {
        require_value(value);
        begin_operation();
        volatile In input=value;
        volatile In half=In(0.5);
        volatile In biased=input+half;
        end_operation(inexact);
        const In adjusted=biased;
        require_value(adjusted);
        const double rounded=std::floor(static_cast<double>(adjusted));
        const long double wide=static_cast<long double>(rounded);
        if(wide<static_cast<long double>(std::numeric_limits<Out>::lowest()) ||
           wide>static_cast<long double>(std::numeric_limits<Out>::max()))
            throw std::runtime_error("point conversion outside destination range");
        return static_cast<Out>(rounded);
    }

public:
    static Vector2Value<Out> convert(const Vector2Value<In>& source,bool& inexact) {
        return {convert_one(source.x,inexact),convert_one(source.y,inexact)};
    }
};

} // namespace gt403::geometry
