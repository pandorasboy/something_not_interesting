#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>

namespace gt403 {
struct JobAsyncDestructorsModel {
    using Byte=std::uint8_t;
    struct State {
        std::array<Byte,256> object{};
        std::array<std::array<Byte,128>,2> impl{};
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
    // Initialized synthetic nonterminal references and exact conditional
    // subobject offsets. Final memory effects, not original C++ lifetimes.
    static void Destroy(State& s,unsigned kind,std::uint64_t asyncBase,std::uint64_t refBase) {
        if(kind>2)throw std::invalid_argument("kind");
        auto release=[](auto& c) {
            const auto count=get(c,8,4);
            if(count<=1 || count>0x7fffffff)throw std::invalid_argument("nonterminal count");
            put(c,8,count-1,4);
        };
        auto base=[&](std::size_t off,unsigned j) {
            if(get(s.object,off+8,8)!=(j==0?0xa00100u:0xb00100u) || get(s.impl[j],0x68,8)!=0)
                throw std::invalid_argument("fixture impl");
            put(s.object,off,asyncBase,8);
            put(s.object,off+8,0,8);
            release(s.impl[j]);
        };
        if(kind==2)base(0x88,1);
        const std::size_t off=kind==0?0:0x48;
        const auto ctrl=get(s.object,off+16,8);
        if(ctrl!=0) {
            if(ctrl!=0xc00100u)throw std::invalid_argument("fixture member");
            release(s.control[0]);
        }
        put(s.object,off+16,0,8);
        base(off,0);
        if(kind!=0)put(s.object,0,refBase,8);
    }
};
}
