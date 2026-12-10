#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <stdexcept>
#include <type_traits>

namespace gt403::RecoveredGeometryModel {
template<class T> using Bits=std::conditional_t<sizeof(T)==4,std::uint32_t,std::uint64_t>;
template<class T> T value(std::uint64_t raw) {
    Bits<T> b=static_cast<Bits<T>>(raw);T x;std::memcpy(&x,&b,sizeof(x));
    if(!(std::isnormal(x)||x==T(0)))throw std::domain_error("outside ordinary FP domain");
    return x;
}
template<class T> std::uint64_t bits(T x) {
    if(!(std::isnormal(x)||x==T(0)))throw std::domain_error("outside ordinary FP domain");
    Bits<T> b;std::memcpy(&b,&x,sizeof(x));return b;
}
template<class T> T mul(T a,T b) {volatile T z=a*b;return value<T>(bits<T>(z));}
template<class T> T add(T a,T b) {volatile T z=a+b;return value<T>(bits<T>(z));}
using Words=std::array<std::uint64_t,16>;
// Exact observed nine-word storage transform. The caller supplies disjoint
// output storage; no claim about matrix class layout or hidden-result ABI.
template<class T> Words matrix_product(const Words& a,const Words& b,unsigned stride) {
    Words out{};
    for(unsigned row=0;row<3;++row)for(unsigned col=0;col<3;++col) {
        const T p0=mul(value<T>(a[3*row]),value<T>(b[col]));
        const T p1=mul(value<T>(a[3*row+1]),value<T>(b[stride+col]));
        const T p2=mul(value<T>(a[3*row+2]),value<T>(b[2*stride+col]));
        out[3*row+col]=bits(add(add(p0,p1),p2));
    }
    return out;
}
template<class T> Words matrix3(const Words& a,const Words& b) {return matrix_product<T>(a,b,3);}
template<class T> Words matrix4(const Words& a,const Words& b) {return matrix_product<T>(a,b,4);}
inline Words dot(const Words& a,const Words& b,unsigned count) {
    float sum=mul(value<float>(a[0]),value<float>(b[0]));
    for(unsigned i=1;i<count;++i)sum=add(sum,mul(value<float>(a[i]),value<float>(b[i])));
    Words out{};out[0]=bits(sum);return out;
}
inline Words dot3(const Words& a,const Words& b){return dot(a,b,3);}
inline Words dot4(const Words& a,const Words& b){return dot(a,b,4);}
inline Words rectadd(const Words& a,const Words& b) {
    Words out{};for(unsigned i=0;i<4;++i)out[i]=bits(add(value<float>(a[i]),value<float>(b[i])));return out;
}
inline Words rect(const Words& a,const Words& b,bool overlap,bool integer) {
    Words out{};
    for(unsigned i=0;i<4;++i) {
        const bool maximum=(i<2)==overlap;
        bool choose_a;
        if(integer) {
            // Signed comparison using an unsigned order transform; avoids
            // implementation-defined signed narrowing for high-bit words.
            auto x=static_cast<std::uint32_t>(a[i])^0x80000000U,y=static_cast<std::uint32_t>(b[i])^0x80000000U;
            choose_a=maximum?x>y:x<y;
        } else {
            const float x=value<float>(a[i]),y=value<float>(b[i]);
            // Strict comparison: equal values (including +/-0) choose B.
            choose_a=maximum?x>y:x<y;
        }
        out[i]=choose_a?a[i]:b[i];
    }
    return out;
}
inline Words overlap(const Words& a,const Words& b){return rect(a,b,true,false);}
inline Words bounds(const Words& a,const Words& b){return rect(a,b,false,false);}
inline Words ioverlap(const Words& a,const Words& b){return rect(a,b,true,true);}
inline Words ibounds(const Words& a,const Words& b){return rect(a,b,false,true);}
}
