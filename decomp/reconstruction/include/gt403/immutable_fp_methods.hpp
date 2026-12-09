#pragma once
#include "gt403/indexed_fp_methods.hpp"
namespace gt403::immutable_fp {
using indexed_fp::Memory;
using indexed_fp::Word;
using indexed_fp::value;
using indexed_fp::bits;
using indexed_fp::read;
using indexed_fp::write;
using indexed_fp::add;
using indexed_fp::sub;
using indexed_fp::mul;
template<class T> T div(T a,T b,std::uint32_t& s){return math_rounding::arithmetic(a,b,'/',s);}
inline std::int64_t signed_word(Word w,unsigned width){
    const Word modulus=Word(1)<<width;
    w&=modulus-1;
    return static_cast<std::int64_t>(w)-static_cast<std::int64_t>((w&(modulus>>1))?modulus:0);
}
inline float int_float(Word w,unsigned width,bool uns,std::uint32_t& s){
    volatile std::int64_t i=uns?static_cast<std::int64_t>(w&((Word(1)<<width)-1)):signed_word(w,width);
    math_rounding::begin();volatile float result=static_cast<float>(i);math_rounding::end(s);
    return math_rounding::guarded<float>(result);
}
inline float narrow(double x,std::uint32_t& s){
    volatile double a=x;math_rounding::begin();
    volatile float result=static_cast<float>(a);math_rounding::end(s);
    return math_rounding::guarded<float>(result);
}
// Constants are exact words from original relocation-free ELF loads.
// The semantic replay independently verifies code and immutable bytes.
struct ImmutableMathModel {
    static float from_degrees(float x,std::uint32_t& s){
        return div(mul(x,value<float>(0x40490fdb),s),value<float>(0x43340000),s);
    }
    static float to_degrees(float x,std::uint32_t& s){
        return div(mul(x,value<float>(0x43340000),s),value<float>(0x40490fdb),s);
    }
    static float UnwindAngle(float x,std::uint32_t& s){
        auto plus=add(x,value<float>(0x43b40000),s);
        auto a=x<0?plus:x;
        auto minus=add(a,value<float>(0xc3b40000),s);
        return a<value<float>(0x43b40000)?a:minus;
    }
    static float GetAngleBetweenTwoAnglesRadians(float a,float b,std::uint32_t& s){
        auto d=sub(a,b,s);
        auto q=div(d,value<float>(0x40c90fdb),s);
        auto f=math_rounding::floor_exact(add(static_cast<double>(q),0.5,s));
        auto product=mul(f,value<double>(0xc01921fb60000000ULL),s);
        return narrow(add(static_cast<double>(d),product,s),s);
    }
    static void GetWorldRectOfTile(Memory& m,Word out,Word x,Word y,std::uint32_t& s){
        auto scale=value<float>(0x42000000);
        auto a=mul(int_float(x,32,false,s),scale,s),b=mul(int_float(y,32,false,s),scale,s);
        write(m,out,a);write(m,out+4,b);
        write(m,out+8,add(a,scale,s));write(m,out+12,add(b,scale,s));
    }
    static void FinalizeMovement(Memory& m,Word self,std::uint32_t& s){
        auto a=read<float>(m,self+8),b=read<float>(m,self+12);
        auto x=div(a,value<float>(0x40d33333),s),y=div(b,value<float>(0x3fa66666),s);
        write(m,self+24,x);write(m,self+28,y);
    }
    static void SetCollisionSize(Memory& m,Word self,float a,float b,std::uint32_t& s){
        write(m,self+16,a);write(m,self+20,b);
        write(m,self+32,div(a,value<float>(0x40d33333),s));
        write(m,self+36,div(b,value<float>(0x3fa66666),s));
    }
    static void StartPuke(Memory& m,Word self,Word time,std::uint32_t& s){
        write(m,self+8812,mul(int_float(time,8,true,s),value<float>(0x3dcccccd),s));
    }
    static void GetWingOffset(Memory& m,Word out,Word x,float scale,std::uint32_t& s){
        auto n=int_float(std::uint32_t(0)-static_cast<std::uint32_t>(x),32,false,s);
        write(m,out,add(mul(scale,value<float>(0x42000000),s),n,s));
        m.store(out+4,4,0xc1800000U);
    }
};
}
