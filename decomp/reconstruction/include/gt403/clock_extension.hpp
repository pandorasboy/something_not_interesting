#pragma once
#include "gt403/clock_state.hpp"
namespace gt403::ClockExtensionModel {
using GameStateModel::U;
using GameStateModel::Timing;
using GameStateModel::from_bits;
using GameStateModel::to_bits;
struct WorldInit { U x,y,tick,reset; };
inline WorldInit ClientInit(Timing t,float x,float y){return {to_bits(x),to_bits(y),t.now(),0};}
inline U IsTransforming(Timing t,float start,U duration){return start+float(duration)>float(t.now());}
inline float TransformationTimeNorm(Timing t,float start,U duration){
    const auto elapsed=std::int32_t(float(t.now())-start);
    return float(elapsed)/float(duration);
}
}
