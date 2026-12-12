#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <algorithm>
namespace gt403::SurfaceConstructionModel {
using U=std::uint64_t;
using Byte=std::uint8_t;
struct State {std::array<Byte,112> object{};std::array<Byte,64> control{};std::array<Byte,32> old{};};
template<class T> U Get(const T& a,unsigned off,unsigned n){U v=0;for(unsigned i=0;i<n;++i)v|=U(a.at(off+i))<<(8*i);return v;}
template<class T> void Put(T& a,unsigned off,U v,unsigned n){for(unsigned i=0;i<n;++i)a.at(off+i)=static_cast<Byte>(v>>(8*i));}
struct Result {U value,allocationSize,allocationResponse;};
inline Result Execute(State& s,U kind,U size,U pointee,U prev,U allocation,U surface,U anim,U ctrl,U sentinel){
    if(kind>3||size>64||!allocation||(kind&&size!=24)||(kind>=2&&(pointee||prev)))throw std::invalid_argument("domain");
    if(kind){
        if(kind==1&&Get(s.object,16,8)!=prev)throw std::invalid_argument("old control");
        if(prev){const auto count=Get(s.old,8,4);if(count<=1||count>0x7fffffff)throw std::invalid_argument("nonterminal");Put(s.old,8,count-1,4);}
        Put(s.control,0,ctrl,8);Put(s.control,8,1,4);Put(s.control,12,1,4);Put(s.control,16,pointee,8);
        Put(s.object,16,allocation,8);
    }
    if(kind>=2){
        Put(s.object,8,0,8);Put(s.object,0,surface,8);Put(s.object,24,0xffff,2);
        std::fill_n(s.object.begin()+28,16,0);std::fill_n(s.object.begin()+48,16,0);
        Put(s.object,64,sentinel,8);Put(s.object,72,0,4);Put(s.object,76,0x101,2);
    }
    if(kind==3){Put(s.object,0,anim,8);Put(s.object,80,0x100000001,8);Put(s.object,88,0,8);}
    return {kind?0:allocation,std::max<U>(1,size),allocation};
}
}
