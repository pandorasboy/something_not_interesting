#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::CustomCowStringFamiliesModel {
using U=std::uint64_t;
using Byte=std::uint8_t;
struct State {std::array<Byte,32> object{};std::array<Byte,16> source{};std::array<Byte,64> representation{};};
template<class T> U Get(const T& a,unsigned off,unsigned n){U v=0;for(unsigned i=0;i<n;++i)v|=U(a.at(off+i))<<(8*i);return v;}
template<class T> void Put(T& a,unsigned off,U v,unsigned n){for(unsigned i=0;i<n;++i)a.at(off+i)=static_cast<Byte>(v>>(8*i));}
inline U Execute(State& s,unsigned kind,U sentinel,U ordinary,U rep,U internalPoint,bool /*selector*/){
    if(kind>5||sentinel==ordinary||(rep!=sentinel&&rep!=ordinary)||Get(s.source,0,8)!=rep+24)throw std::invalid_argument("domain");
    if(rep!=sentinel){
        const auto count=Get(s.representation,16,4);
        if(count>0x7ffffffe||(kind>=4&&!count))throw std::invalid_argument("nonterminal/nonoverflowing count");
        Put(s.representation,16,kind<4?count+1:count-1,4);
    }
    if(kind==2)Put(s.object,0,rep+24,8);
    if(kind==3){Put(s.object,0,internalPoint,8);Put(s.object,8,0,4);Put(s.object,16,rep+24,8);}
    return kind<2?rep+24:0;
}
}
