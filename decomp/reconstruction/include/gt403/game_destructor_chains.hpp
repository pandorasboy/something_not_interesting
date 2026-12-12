#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <vector>
namespace gt403 {
struct GameDestructorChainsModel {
    using Byte=std::uint8_t;
    struct State {std::array<Byte,256> object{};std::array<Byte,32> control{};};
    using Tree=std::map<std::uint64_t,std::array<std::uint64_t,2>>;
    template<class T> static std::uint64_t get(const T& a,std::size_t off,unsigned n) {
        std::uint64_t v=0;
        for(unsigned i=0;i<n;++i)v|=std::uint64_t(a.at(off+i))<<(8*i);
        return v;
    }
    template<class T> static void put(T& a,std::size_t off,std::uint64_t v,unsigned n) {
        for(unsigned i=0;i<n;++i)a.at(off+i)=static_cast<Byte>(v>>(8*i));
    }
    static std::vector<std::uint64_t> Destroy(State& s,unsigned kind,std::uint64_t base,std::uint64_t finalPoint,std::uint64_t soundPoint,std::uint64_t control,std::uint64_t root,const Tree& tree) {
        if(kind>4)throw std::invalid_argument("kind");
        std::vector<std::uint64_t> freed;std::set<std::uint64_t> seen;
        auto release=[&](std::uint64_t p){if(p){if(!seen.insert(p).second)throw std::invalid_argument("duplicate release");freed.push_back(p);}};
        auto erase=[&](auto&& self,std::uint64_t p)->void{
            if(p){const auto& links=tree.at(p);self(self,links[1]);release(p);self(self,links[0]);}
        };
        if(kind==0){
            release(get(s.object,0xe8,8));release(get(s.object,0xd0,8));erase(erase,root);put(s.object,0,finalPoint,8);
        } else if(kind==1||kind==2){
            const auto off=kind==1?0u:0x40u;
            put(s.object,off,soundPoint,8);
            if(kind==2){
                put(s.object,0,finalPoint,8);
                const auto p=get(s.object,0x10,8);
                if(p){const auto count=get(s.control,8,4);if(p!=control||count<=1)throw std::invalid_argument("control");put(s.control,8,count-1,4);}
            }
        } else if(kind==3){put(s.object,0,finalPoint,8);release(get(s.object,8,8));}
        if(kind!=3)release(base);
        return freed;
    }
};
}
