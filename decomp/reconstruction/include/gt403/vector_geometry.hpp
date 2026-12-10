#pragma once
#include <cfenv>
#include <cmath>
#include <stdexcept>
#include <type_traits>

namespace gt403::geometry {

// Bounded semantic models for seven exact CL_Vec2 geometry bodies.
// This is not an assertion about the original class layout or calling ABI.
// Admitted inputs/intermediates/results are finite normal values or signed
// zero, FPCR is the default round-to-nearest mode, and only FPSR.IXC is kept.
template<class T>
struct Vector2Value { T x{}; T y{}; };

template<class T>
struct VectorGeometryModel {
    static_assert(std::is_same_v<T,float> || std::is_same_v<T,double>);
    using Vec2=Vector2Value<T>;

private:
    static void require_value(T value) {
        if(!(std::isnormal(value) || value==T(0)))
            throw std::runtime_error("outside guarded geometry FP domain");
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

    static T multiply(T lhs,T rhs,bool& inexact) {
        require_value(lhs); require_value(rhs);
        begin_operation();
        volatile T a=lhs, b=rhs;
        volatile T result=a*b;
        end_operation(inexact);
        const T value=result;
        require_value(value);
        return value;
    }

    static T add(T lhs,T rhs,bool& inexact) {
        require_value(lhs); require_value(rhs);
        begin_operation();
        volatile T a=lhs, b=rhs;
        volatile T result=a+b;
        end_operation(inexact);
        const T value=result;
        require_value(value);
        return value;
    }

    static T subtract(T lhs,T rhs,bool& inexact) {
        require_value(lhs); require_value(rhs);
        begin_operation();
        volatile T a=lhs, b=rhs;
        volatile T result=a-b;
        end_operation(inexact);
        const T value=result;
        require_value(value);
        return value;
    }

    static T square_root(T value,bool& inexact) {
        require_value(value);
        begin_operation();
        volatile T input=value;
        volatile T result=std::sqrt(input);
        end_operation(inexact);
        const T output=result;
        require_value(output);
        return output;
    }

    static float narrow(double value,bool& inexact) {
        require_value(value);
        begin_operation();
        volatile double input=value;
        volatile float result=static_cast<float>(input);
        end_operation(inexact);
        const float output=result;
        require_value(output);
        return output;
    }

    static float add_half(float value,bool& inexact) {
        require_value(value);
        begin_operation();
        volatile float input=value;
        volatile float half=0.5f;
        volatile float result=input+half;
        end_operation(inexact);
        const float output=result;
        require_value(output);
        return output;
    }

    static float floor_minus_infinity(float value,bool& inexact) {
        require_value(value);
        begin_operation();
        volatile float input=value;
        volatile float result=std::floor(input);
        end_operation(inexact);
        const float output=result;
        require_value(output);
        return output;
    }

    static double rounded_component(double value,bool& inexact) {
        const float narrowed=narrow(value,inexact);
        const float biased=add_half(narrowed,inexact);
        const float rounded=floor_minus_infinity(biased,inexact);
        return static_cast<double>(rounded);
    }

public:
    // FCVTN -> FADD #0.5 -> FRINTM -> FCVTL, independently per lane.
    static Vec2 round(const Vec2& source,bool& inexact) {
        return {rounded_component(source.x,inexact),
                rounded_component(source.y,inexact)};
    }

    // The no-argument native overload stores the rounded pair back to *this.
    static void round_in_place(Vec2& value,bool& inexact) {
        value=round(value,inexact);
    }

    // FMUL x*x; FMUL y*y; FADD; FSQRT. The native NaN-only PLT fallback
    // is intentionally outside this finite-input semantic model.
    static T length(const Vec2& value,bool& inexact) {
        const T xx=multiply(value.x,value.x,inexact);
        const T yy=multiply(value.y,value.y,inexact);
        const T sum=add(xx,yy,inexact);
        return square_root(sum,inexact);
    }

    // Subtract corresponding lanes, square, sum and FSQRT. The native
    // NaN-only sqrt/sqrtf PLT fallback is outside this finite-input model.
    static T distance(const Vec2& lhs,const Vec2& rhs,bool& inexact) {
        const T dx=subtract(lhs.x,rhs.x,inexact);
        const T dy=subtract(lhs.y,rhs.y,inexact);
        const T xx=multiply(dx,dx,inexact);
        const T yy=multiply(dy,dy,inexact);
        const T sum=add(xx,yy,inexact);
        return square_root(sum,inexact);
    }

    // CL_Vec2<float> construction from CL_Pointx<double> narrows each lane.
    static Vec2 from_double_point(const Vector2Value<double>& source,bool& inexact) {
        return {narrow(source.x,inexact),narrow(source.y,inexact)};
    }
};

} // namespace gt403::geometry
