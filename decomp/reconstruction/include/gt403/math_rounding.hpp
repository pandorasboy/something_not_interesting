#pragma once
#include <cfenv>
#include <cmath>
#include <cstdint>
#include <stdexcept>
#include <limits>
namespace gt403::math_rounding {
// Exact ordinary IEEE domain. No exceptional-value or nondefault FPCR
// equivalence. Volatile temporaries preserve original precision boundaries.
template<class T> inline T guarded(T x) {
    if(!(std::isnormal(x)||x==T(0)))throw std::runtime_error("outside guarded FP domain");
    return x;
}
inline void begin() {
    if(std::fegetround()!=FE_TONEAREST||std::feclearexcept(FE_ALL_EXCEPT))
        throw std::runtime_error("unsupported rounding environment");
}
inline void end(std::uint32_t& status) {
    auto flags=std::fetestexcept(FE_ALL_EXCEPT);
    if(flags&~FE_INEXACT)throw std::runtime_error("unsupported FP exception");
    if(flags&FE_INEXACT)status|=16;
}
template<class T> inline T arithmetic(T a,T b,char op,std::uint32_t& status) {
    volatile T x=guarded(a),y=guarded(b);
    begin();volatile T z=T(0);
    switch(op){case '+':z=x+y;break;case '-':z=x-y;break;case '*':z=x*y;break;case '/':z=x/y;break;default:throw std::logic_error("operation");}
    end(status);return guarded<T>(z);
}
template<class T> inline T floor_exact(T x) {
    // FRINTM suppresses inexact, preserving signed zero.
    x=guarded(x);auto t=std::floor(x);return t==T(0)?std::copysign(T(0),x):t;
}
inline float GetFract(float x,std::uint32_t& status) {
    return arithmetic(x,floor_exact(x),'-',status);
}
inline float ModNearestInt(float x,float period,std::uint32_t& status) {
    auto quotient=arithmetic(x,period,'/',status); // original binary32 division
    auto shifted=arithmetic(static_cast<double>(quotient),0.5,'+',status);
    auto multiple=arithmetic(floor_exact(shifted),static_cast<double>(period),'*',status);
    auto difference=arithmetic(static_cast<double>(x),multiple,'-',status);
    volatile double d=difference;
    begin();volatile float result=static_cast<float>(d);end(status);
    return guarded<float>(result);
}
static_assert(sizeof(float)==4&&sizeof(double)==8&&std::numeric_limits<float>::is_iec559&&std::numeric_limits<double>::is_iec559,"IEEE binary32/64 required");
}
