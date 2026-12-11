#pragma once
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <vector>
#include <type_traits>

namespace gt403::BoundedIntrinsicModel {
using Word=std::uint64_t;
using Lanes=std::array<Word,4>;
using Bytes=std::vector<std::uint8_t>;
// All FP input lanes are exact dyadic quarters of bounded integers.
// The native exceptional sqrt fallback is outside this contract.
template<class T> Word real_norm(const Lanes& a,const Lanes& b,unsigned lanes,bool distance){
    using Bits=std::conditional_t<sizeof(T)==4,std::uint32_t,std::uint64_t>;
    auto from=[](Word v){Bits raw=static_cast<Bits>(v);T x;std::memcpy(&x,&raw,sizeof(x));return x;};
    T sum=0;
    for(unsigned i=0;i<lanes;++i){
        T x=from(a[i]),y=distance?from(b[i]):T(0);
        if(!std::isfinite(x)||!std::isfinite(y)||std::abs(x)>8||std::abs(y)>8||
           std::trunc(x*4)!=x*4||std::trunc(y*4)!=y*4)throw std::invalid_argument("norm domain");
        T delta=x-y;sum+=delta*delta;
    }
    T result=std::sqrt(sum);Bits bits;std::memcpy(&bits,&result,sizeof(bits));return bits;
}
inline Word integer_norm(const Lanes& a,const Lanes& b,unsigned width,unsigned lanes,bool distance,bool sign){
    if(width!=8&&width!=16&&width!=32)throw std::invalid_argument("lane width");
    const Word mask=(Word(1)<<width)-1;
    auto decode=[&](Word v){
        if(v>mask)throw std::invalid_argument("lane bits");
        auto x=static_cast<std::int64_t>(v);
        if(sign&&(v&(Word(1)<<(width-1))))x-=std::int64_t(1)<<width;
        if(x < -31||x>31)throw std::invalid_argument("lane domain");
        return x;
    };
    std::int64_t sum=0;
    for(unsigned i=0;i<lanes;++i){
        const auto d=decode(a[i])-(distance?decode(b[i]):0);
        if(!sign&&width==32&&d<0)throw std::invalid_argument("unsigned subtraction domain");
        sum+=d*d;
    }
    return static_cast<Word>(std::sqrt(static_cast<double>(sum))+0.5);
}
inline Word norm(const Lanes& a,const Lanes& b,unsigned kind,unsigned width,unsigned lanes,bool distance){
    if(lanes!=3&&lanes!=4)throw std::invalid_argument("lanes");
    if(kind==0){
        if(width==32)return real_norm<float>(a,b,lanes,distance);
        if(width==64)return real_norm<double>(a,b,lanes,distance);
        throw std::invalid_argument("FP width");
    }
    if(kind>2)throw std::invalid_argument("kind");
    return integer_norm(a,b,width,lanes,distance,kind==2);
}
// Byte-copy and overlapping-move semantics are confined to seeded storage.
// The OR-of-XOR equality contract makes no timing/security guarantee.
inline Word bytes(unsigned mode,std::size_t a,std::size_t b,std::size_t count,unsigned value,Bytes& data){
    auto check=[&](std::size_t pos){if(pos>data.size()||count>data.size()-pos)throw std::out_of_range("byte span");};
    if(mode==5&&a==0xffff)return 0;
    check(a);
    if(mode==0||mode==1||mode==3||mode==4)check(b);
    switch(mode){
    case 0:case 1:{
        Bytes source(data.begin()+b,data.begin()+b+count);
        for(std::size_t i=0;i<count;++i)data[a+i]=source[i];
        return 0;
    }
    case 2:
        if(value>255)throw std::invalid_argument("byte fill");
        for(std::size_t i=0;i<count;++i)data[a+i]=static_cast<std::uint8_t>(value);
        return 0;
    case 3:
        for(std::size_t i=0;i<count;++i){
            const auto d=int(data[a+i])-int(data[b+i]);if(d)return static_cast<std::uint32_t>(d);
        }return 0;
    case 4:{
        unsigned diff=0;for(std::size_t i=0;i<count;++i)diff|=data[a+i]^data[b+i];return diff;
    }
    case 5:{
        std::size_t n=0;while(n<count&&data[a+n])++n;return n;
    }
    default:throw std::invalid_argument("byte operation");
    }
}
}
