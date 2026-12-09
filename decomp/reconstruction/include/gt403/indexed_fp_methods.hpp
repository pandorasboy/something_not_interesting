#pragma once
#include "gt403/math_rounding.hpp"
#include <array>
#include <cstdint>
#include <cstring>
#include <type_traits>
namespace gt403::indexed_fp {
using Word=std::uint64_t;
struct Memory {
    virtual ~Memory()=default;
    virtual Word load(Word address,unsigned bytes)=0;
    virtual void store(Word address,unsigned bytes,Word value)=0;
};
template<class T> T value(Word w) {
    using U=typename std::conditional<sizeof(T)==4,std::uint32_t,std::uint64_t>::type;
    U u=static_cast<U>(w);T v;std::memcpy(&v,&u,sizeof(v));return math_rounding::guarded(v);
}
template<class T> Word bits(T v) {
    using U=typename std::conditional<sizeof(T)==4,std::uint32_t,std::uint64_t>::type;
    U u{};std::memcpy(&u,&v,sizeof(v));return u;
}
template<class T> T read(Memory& m,Word a) {return value<T>(m.load(a,sizeof(T)));}
template<class T> void write(Memory& m,Word a,T x){m.store(a,sizeof(T),bits(x));}
template<class T> T mul(T a,T b,std::uint32_t& s){return math_rounding::arithmetic(a,b,'*',s);}
template<class T> T add(T a,T b,std::uint32_t& s){return math_rounding::arithmetic(a,b,'+',s);}
template<class T> T sub(T a,T b,std::uint32_t& s){return math_rounding::arithmetic(a,b,'-',s);}
// Named memory-effect contracts, not reconstructed aggregate ABI.
// Column and component indices refer only to the observed word offsets.
struct MatrixScaleTranslate {
    template<class T> static void scale_self(Memory& m,Word self,T x,T y,T z,std::uint32_t& status){
        std::array<T,12> source{},result{};const std::array<T,3> scale{x,y,z};
        for(unsigned i=0;i<12;++i)source[i]=read<T>(m,self+i*sizeof(T));
        for(unsigned i=0;i<12;++i)result[i]=mul(source[i],scale[i/4],status);
        for(unsigned i=0;i<12;++i)write(m,self+i*sizeof(T),result[i]);
    }
    static void translate_self(Memory& m,Word self,float x,float y,float z,std::uint32_t& status){
        std::array<float,16> a{};std::array<float,4> out{};
        for(unsigned i=0;i<16;++i)a[i]=read<float>(m,self+4*i);
        for(unsigned i=0;i<4;++i){
            auto xy=add(mul(a[i],x,status),mul(a[i+4],y,status),status);
            auto xyz=add(xy,mul(a[i+8],z,status),status);
            out[i]=add(a[i+12],xyz,status);
        }
        for(unsigned i=0;i<4;++i)write(m,self+48+4*i,out[i]);
    }
};
struct VectorScale {
    template<class T,unsigned N> static void scale(Memory& m,Word source,Word destination,T factor,std::uint32_t& status){
        std::array<T,N> a{};
        for(unsigned i=0;i<N;++i)a[i]=read<T>(m,source+i*sizeof(T));
        for(auto& x:a)x=mul(x,factor,status);
        for(unsigned i=0;i<N;++i)write(m,destination+i*sizeof(T),a[i]);
    }
    static void ScaleRect(Memory& m,Word source,Word destination,float factor,std::uint32_t& s){scale<float,4>(m,source,destination,factor,s);}
    static void LerpVector(Memory& m,Word a,Word b,Word destination,float factor,std::uint32_t& s){
        std::array<float,3> x{},y{};
        for(unsigned i=0;i<3;++i){x[i]=read<float>(m,a+4*i);y[i]=read<float>(m,b+4*i);}
        for(unsigned i=0;i<3;++i)x[i]=sub(x[i],mul(sub(x[i],y[i],s),factor,s),s);
        for(unsigned i=0;i<3;++i)write(m,destination+4*i,x[i]);
    }
};
struct ParticleIndexed {
    static void set_size(Memory& m,Word self,float factor,std::uint32_t& s){
        auto a=read<float>(m,self+72),b=read<float>(m,self+76);
        // STP S0,S0 writes both original size words.
        write(m,self+24,factor);write(m,self+28,factor);
        a=mul(a,factor,s);b=mul(b,factor,s);
        write(m,self+72,a);write(m,self+76,b);
    }
    static void motion_process(Memory& m,Word self,float factor,std::uint32_t& s){
        std::array<float,2> x{},v{};
        for(unsigned i=0;i<2;++i){v[i]=read<float>(m,self+140+4*i);x[i]=read<float>(m,self+216+4*i);}
        for(unsigned i=0;i<2;++i)x[i]=add(x[i],mul(v[i],factor,s),s);
        for(unsigned i=0;i<2;++i)write(m,self+216+4*i,x[i]);
    }
};
}
