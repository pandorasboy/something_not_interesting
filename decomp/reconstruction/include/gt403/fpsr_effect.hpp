#pragma once
#include <array>
#include <cfenv>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
namespace gt403::FpsrEffectModel {
using U=std::uint64_t;using W=std::uint32_t;
struct Q {U lo,hi;};
struct State {std::array<U,31> x;std::array<Q,32> q;U sp,nzcv,fpcr,fpsr,pc;};
inline float from_bits(W w){float f;std::memcpy(&f,&w,4);return f;}
inline W to_bits(float f){W w;std::memcpy(&w,&f,4);return w;}
inline void scalar(State& s,unsigned n,W value){s.q[n]={value,0};}
inline W flags(int e){
    return (e&FE_INVALID?1u:0u)|(e&FE_DIVBYZERO?2u:0u)|(e&FE_OVERFLOW?4u:0u)|
           (e&FE_UNDERFLOW?8u:0u)|(e&FE_INEXACT?16u:0u);
}
inline W arithmetic(State& s,W a,W b,unsigned op){
    // Default FPCR, finite normal literal operands, host binary32 nearest-even.
    if(std::feclearexcept(FE_ALL_EXCEPT)!=0)throw std::runtime_error("fenv clear");
    volatile float x=from_bits(a),y=from_bits(b),z=0;
    if(op==0)z=x+y;
    else if(op==1)z=x*y;
    else z=x-y;
    s.fpsr|=flags(std::fetestexcept(FE_ALL_EXCEPT));
    return to_bits(z);
}
inline State HandleExceptions(State s,const std::array<W,3>& c){
    if(s.fpcr||!std::numeric_limits<float>::is_iec559||std::fegetround()!=FE_TONEAREST)
        throw std::invalid_argument("FP domain");
    const U mask=s.x[0];
    if(mask&1){scalar(s,1,0);scalar(s,0,0x7fc00000u);s.fpsr|=1;s.x[1]=s.fpsr;}
    if(mask&2){scalar(s,2,0);scalar(s,1,0x3f800000u);scalar(s,0,0x7f800000u);s.fpsr|=2;s.x[1]=s.fpsr;}
    if(mask&4){scalar(s,2,c[1]);scalar(s,1,c[0]);scalar(s,0,arithmetic(s,c[0],c[1],0));s.x[1]=s.fpsr;}
    if(mask&8){scalar(s,1,c[2]);scalar(s,0,arithmetic(s,c[2],c[2],1));s.x[1]=s.fpsr;}
    if(mask&16){scalar(s,2,0x3f800000u);scalar(s,1,c[0]);scalar(s,0,arithmetic(s,c[0],0x3f800000u,2));s.x[0]=s.fpsr;}
    s.pc=s.x[30];return s;
}
inline std::array<U,100> words(const State& s){
    std::array<U,100> a{};unsigned n=0;
    for(auto x:s.x)a[n++]=x;
    for(auto q:s.q){a[n++]=q.lo;a[n++]=q.hi;}
    a[n++]=s.sp;a[n++]=s.nzcv;a[n++]=s.fpcr;a[n++]=s.fpsr;a[n++]=s.pc;
    return a;
}
inline State from_words(const std::array<U,100>& a){
    State s{};unsigned n=0;
    for(auto& x:s.x)x=a[n++];
    for(auto& q:s.q){q.lo=a[n++];q.hi=a[n++];}
    s.sp=a[n++];s.nzcv=a[n++];s.fpcr=a[n++];s.fpsr=a[n++];s.pc=a[n++];
    return s;
}
}
