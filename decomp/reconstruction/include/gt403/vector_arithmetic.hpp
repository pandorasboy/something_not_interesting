#pragma once
#include <cfenv>
#include <cmath>
#include <cstdint>
#include <stdexcept>
#include <type_traits>

namespace gt403::geometry {

// Semantic CL_Vec2 arithmetic recovered from exact AArch64 bodies. This is a
// value model, not a declaration of the original class layout or ABI.
// The admitted FP domain is default round-to-nearest, finite normal values
// and signed zeros, with cumulative FPSR.IXC only.
template<class T>
struct VectorArithmeticModel {
    static_assert(std::is_same_v<T,float> || std::is_same_v<T,double>);

    struct Vec2 {
        T x{};
        T y{};
    };

private:
    static void require_value(T value) {
        if(!(std::isnormal(value) || value==T(0)))
            throw std::runtime_error("outside guarded ordinary FP domain");
    }

    static void begin_operation() {
        if(std::fegetround()!=FE_TONEAREST || std::feclearexcept(FE_ALL_EXCEPT)!=0)
            throw std::runtime_error("unsupported host FP environment");
    }

    static void end_operation(bool& inexact) {
        const int flags=std::fetestexcept(FE_ALL_EXCEPT);
        if(flags & ~FE_INEXACT)
            throw std::runtime_error("unsupported FP exception");
        inexact = inexact || ((flags & FE_INEXACT)!=0);
    }

    static T multiply(T left,T right,bool& inexact) {
        require_value(left);
        require_value(right);
        begin_operation();
        volatile T a=left;
        volatile T b=right;
        volatile T result=a*b;
        end_operation(inexact);
        const T value=result;
        require_value(value);
        return value;
    }

    static T add(T left,T right,bool& inexact) {
        require_value(left);
        require_value(right);
        begin_operation();
        volatile T a=left;
        volatile T b=right;
        volatile T result=a+b;
        end_operation(inexact);
        const T value=result;
        require_value(value);
        return value;
    }

public:
    // Both native dot overloads implement this same ordered operation:
    // (lhs.x * rhs.x) + (lhs.y * rhs.y), with separate FP roundings.
    static T dot(const Vec2& lhs,const Vec2& rhs,bool& inexact) {
        const T first=multiply(lhs.x,rhs.x,inexact);
        const T second=multiply(lhs.y,rhs.y,inexact);
        return add(first,second,inexact);
    }

    // CL_Vec2<T>::operator*(CL_Vec2<T> const&) const.
    static Vec2 componentwise_multiply(const Vec2& lhs,const Vec2& rhs,bool& inexact) {
        const T left_x=lhs.x;
        const T left_y=lhs.y;
        const T right_x=rhs.x;
        const T right_y=rhs.y;
        return {multiply(left_x,right_x,inexact),multiply(left_y,right_y,inexact)};
    }

    // CL_Vec2<T>::operator*=(CL_Vec2<T> const&). The native pair load captures
    // both original lhs components; rhs.y is read after the first lhs store.
    static Vec2& multiply_assign(Vec2& lhs,const Vec2& rhs,bool& inexact) {
        const T right_x=rhs.x;
        const T left_x=lhs.x;
        const T left_y=lhs.y;
        lhs.x=multiply(right_x,left_x,inexact);
        const T right_y=rhs.y;
        lhs.y=multiply(right_y,left_y,inexact);
        return lhs;
    }
};

} // namespace gt403::geometry
