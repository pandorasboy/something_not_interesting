#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
namespace gt403 {
struct BoostMemberInvokersModel {
    using Byte=std::uint8_t;
    struct Effect { std::size_t offset,width; std::uint64_t value; };
    struct State {
        std::array<Byte,32> buffer{};
        std::array<Byte,2048> object{};
    };
    struct Dispatch {std::uint64_t receiver,argument,target;};
    template<class T> static std::uint64_t get(const T& a,std::size_t off,unsigned n) {
        std::uint64_t v=0;
        for(unsigned i=0;i<n;++i)v|=std::uint64_t(a.at(off+i))<<(8*i);
        return v;
    }
    template<class T> static void put(T& a,std::size_t off,std::uint64_t v,unsigned n) {
        for(unsigned i=0;i<n;++i)a.at(off+i)=static_cast<Byte>(v>>(8*i));
    }
    // Conditional, zero-adjustment member-pointer representation only.
    // The target descriptor is independently pinned to the original leaf.
    static Dispatch Invoke(State& s,std::uint64_t base,std::uint64_t arg,
        std::uint64_t definedTarget,std::uint64_t point,std::uint64_t slot,
        const std::array<Effect,2>& effects,unsigned count) {
        const auto pmf=get(s.buffer,0,8),adj=get(s.buffer,8,8),receiver=get(s.buffer,16,8);
        if(receiver!=base||adj>1||count>effects.size())throw std::invalid_argument("fixture domain");
        std::uint64_t target=pmf;
        if(adj==1) {
            if(!point||get(s.object,0,8)!=point||pmf!=slot)throw std::invalid_argument("slot identity");
            target=definedTarget;
        }
        if(target!=definedTarget)throw std::invalid_argument("target identity");
        for(unsigned i=0;i<count;++i) {
            const auto& e=effects[i];
            if(e.offset<8||e.offset+e.width>s.object.size()||(e.width!=1&&e.width!=4&&e.width!=8)||e.offset%e.width||e.value>1)
                throw std::invalid_argument("callback field");
            put(s.object,e.offset,e.value,static_cast<unsigned>(e.width));
        }
        return {receiver,arg,target};
    }
};
}
