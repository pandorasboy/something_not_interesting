#pragma once
#include <array>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
namespace gt403 {
struct JobAsyncConstructorsModel {
    using Byte=std::uint8_t;
    struct State {
        std::array<Byte,256> object{};
        std::array<Byte,128> source{};
        std::array<Byte,40> step{};
        std::array<std::array<Byte,32>,2> control{};
    };
    template<class T> static std::uint64_t get(const T& a,std::size_t off,unsigned n) {
        std::uint64_t v=0;
        for(unsigned i=0;i<n;++i)v|=std::uint64_t(a.at(off+i))<<(8*i);
        return v;
    }
    template<class T> static void put(T& a,std::size_t off,std::uint64_t v,unsigned n) {
        for(unsigned i=0;i<n;++i)a.at(off+i)=static_cast<Byte>(v>>(8*i));
    }
    static void Construct(State& s,std::uint64_t jobPoint,std::uint64_t memberPoint,std::uint64_t defaultDescription,std::uint64_t timeout) {
        const auto first=get(s.source,8,8);
        if(first!=0xa00100u)throw std::invalid_argument("nonnull source Internal");
        const bool def=get(s.step,0,8)==0&&(get(s.step,8,8)&1)==0&&get(s.step,16,8)==0&&(get(s.step,24,8)&1)==0;
        put(s.object,0,jobPoint,8);
        put(s.object,8,0,4);put(s.object,12,1,4);put(s.object,16,timeout,8);
        if(def) {
            put(s.object,0x18,0x30,8);put(s.object,0x20,1,8);
            put(s.object,0x28,0,8);put(s.object,0x30,0,8);put(s.object,0x38,defaultDescription,8);
        } else std::copy(s.step.begin(),s.step.end(),s.object.begin()+0x18);
        put(s.object,0x40,0,4);put(s.object,0x44,0,1);put(s.object,0x45,0,1);
        put(s.object,0x48,memberPoint,8);
        for(unsigned i=0;i<2;++i) {
            const auto ptr=get(s.source,8+8*i,8);put(s.object,0x50+8*i,ptr,8);
            if(ptr!=0) {
                if(ptr!=(i==0?0xa00100u:0xb00100u))throw std::invalid_argument("control identity");
                const auto count=get(s.control[i],8,4);
                if(count==0||count>=0x7fffffff)throw std::invalid_argument("count");
                put(s.control[i],8,count+1,4);
            }
        }
    }
};
}
