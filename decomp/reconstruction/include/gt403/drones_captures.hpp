#pragma once
#include "gt403/game_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::DronesCaptureModel {
using U=std::uint64_t;using W=std::uint32_t;
using GameStateModel::from_bits;using GameStateModel::to_bits;
using Input=std::array<U,20>;
using Result=std::array<U,6>;
struct CapturedParticleTransform {
    float object_x,object_y,base_x,base_y,mul_x,mul_y,extra_x,extra_y,table_x,table_y;
    std::int64_t count;
    std::array<W,2> Position() const {
        const float x=(mul_x*table_x+base_x)+extra_x*(object_x*float(count));
        const float y=(mul_y*table_y+base_y)+extra_y*object_y;
        return {to_bits(x),to_bits(y)};
    }
};
inline Result UpdatePunchParticleInvocation(const CapturedParticleTransform& x,const std::array<W,4>& old){
    const auto p=x.Position();return {p[0],p[1],old[0],old[1],old[2],old[3]};
}
inline Result StartPunchParticleInvocation(const CapturedParticleTransform& x,const std::array<W,4>& copied){
    return UpdatePunchParticleInvocation(x,copied);
}
inline Result Evaluate(U kind,const Input& v){
    if(v[0]>=8||kind>1)throw std::invalid_argument("capture model domain");
    const W c=v[1];const std::int64_t count=c&0x80000000u?std::int64_t(c)-0x100000000LL:c;
    const auto f=[&](unsigned i){return from_bits(W(v[i]));};
    const CapturedParticleTransform x{f(2),f(3),f(4),f(5),f(6),f(7),f(8),f(9),f(10),f(11),count};
    if(kind==0)return StartPunchParticleInvocation(x,{W(v[12]),W(v[13]),W(v[14]),W(v[15])});
    return UpdatePunchParticleInvocation(x,{W(v[16]),W(v[17]),W(v[18]),W(v[19])});
}
}
