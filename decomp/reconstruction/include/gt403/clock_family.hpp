#pragma once
#include "gt403/clock_state.hpp"
#include <array>
#include <vector>
namespace gt403::ClockFamilyModel {
using GameStateModel::U;
using GameStateModel::Timing;
using GameStateModel::to_bits;
inline std::vector<U> LegsReset(Timing t,bool springy){
    U tick=t.now();std::vector<U> result{0,tick,tick,0,0,0,0,0,tick,0};
    if(springy)result.push_back(0);
    return result;
}
inline std::vector<U> RaptorLegsReset(Timing t){return LegsReset(t,false);}
inline std::vector<U> RaptorLegsOnRespawned(Timing t){return LegsReset(t,false);}
inline std::vector<U> SpringyLegsReset(Timing t){return LegsReset(t,true);}
inline std::vector<U> SpringyLegsOnRespawned(Timing t){return LegsReset(t,true);}
inline std::vector<U> AnimatedHoodResetAllocated(Timing t){return {0,t.now(),t.now(),0};}
inline std::vector<U> MasterMagicPunchJustEnded(Timing t,const std::array<U,16>& source,U count){
    std::vector<U> result{3,to_bits(float(t.now()))};
    result.insert(result.end(),source.begin(),source.begin()+2*count);return result;
}
inline std::vector<U> MasterMagic12432PunchJustEnded(Timing t,const std::array<U,16>& s,U n){return MasterMagicPunchJustEnded(t,s,n);}
inline std::vector<U> MasterMagic12432PunchJustEndedThunk(Timing t,const std::array<U,16>& s,U n){return MasterMagicPunchJustEnded(t,s,n);}
inline std::vector<U> MasterMagic12434PunchJustEnded(Timing t,const std::array<U,16>& s,U n){return MasterMagicPunchJustEnded(t,s,n);}
inline std::vector<U> MasterMagic12434PunchJustEndedThunk(Timing t,const std::array<U,16>& s,U n){return MasterMagicPunchJustEnded(t,s,n);}
inline U TimeGetAsSecondsSinceMidnight(Timing t,U midnight,U old){
    const U seconds=midnight+(t.first-old)/1000u;
    const std::int64_t signedSeconds=seconds<0x80000000u?std::int64_t(seconds):std::int64_t(seconds)-0x100000000ll;
    return U(signedSeconds%86400);
}
}
