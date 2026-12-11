#pragma once
#include "gt403/game_state.hpp"
#include <algorithm>
namespace gt403::ClockStateModel {
using GameStateModel::U;
using GameStateModel::Timing;
using GameStateModel::from_bits;
using GameStateModel::to_bits;
inline std::int64_t signed_word(U x){return x<0x80000000u?std::int64_t(x):std::int64_t(x)-0x100000000ll;}
inline U GetTick(Timing t,U system){return system?t.second:t.first;}
inline U IsTimeOver(Timing t,U deadline){return deadline<t.first;}
inline U TimeLastPicketWasSentInMS(Timing t,U sent){return t.now()-sent;}
inline U BossOnHit(Timing t,U duration){return t.now()+duration;}
inline U UpdateEndTime(Timing t,U duration){return t.now()+duration;}
inline U TransformationTime(Timing t,float start){return U(std::int32_t(float(t.now())-start));}
inline U OnJustToggledTransformation(Timing t){return to_bits(float(t.now()));}
struct DoomPosition{U x,y,tick;};
inline DoomPosition DoomStaffOnKilled(Timing t,U x,U y){return {x,y,t.now()};}
inline U TextOnDisable(Timing t,bool enabled,U prior){return enabled?t.first+1000:prior;}
inline float GetAudioTimer(Timing t,U start){return float(t.now()-start)/1000.0f;}
inline U CanPlayJazzAudioAgain(Timing t,U start,float threshold){return GetAudioTimer(t,start)>threshold;}
inline U SetPunch(Timing t,bool active){return active?t.now():0;}
inline U SetShowFindItemArrow(Timing t,U duration){return t.now()+duration;}
struct Legs{U x,y,tick;};
inline Legs LegsOnDeath(Timing t,bool attached,Legs previous,float x,float y,float dx,float dy){
    return attached?Legs{to_bits(x+dx),to_bits(y+dy),t.now()}:previous;
}
inline U FrameQuotient(Timing t,U delay){return delay?t.now()/delay:0;}
inline U BraidedGoldenHairUpdate(Timing t,U count,U delay){const U q=FrameQuotient(t,delay);return count?q%count:q;}
inline U GetCurrentBranchesFrame(Timing t,U start,U delay){
    const auto diff=signed_word(t.now()-start);
    const auto q=delay?diff/std::int64_t(delay):0;
    return U(std::clamp(q,std::int64_t(0),std::int64_t(3)));
}
inline U TorchOfEnlightenmentUpdate(Timing t,bool attached,U count,U delay,U previous){
    return attached?BraidedGoldenHairUpdate(t,count,delay):previous;
}
inline U ProjectileIsAlive(Timing t,U protocol,U deadline){return signed_word(protocol)>=999999&&t.now()<deadline;}
struct Cooldown {U allowed,deadline;};
inline Cooldown CooldownAt(Timing t,U deadline,U interval){
    return deadline<=t.second?Cooldown{1,t.second+interval}:Cooldown{0,deadline};
}
inline U GermanShepherdUpdate(Timing t,U action,U delay){return FrameQuotient(t,delay)%(action==4?2:3);}
struct Shamrock{U ticks,last;};
inline Shamrock UpdateShamrocksTicks(Timing t,U last,U ticks,U delta){
    return last==t.now()?Shamrock{ticks,last}:Shamrock{ticks+delta,t.now()};
}
inline U TimeSinceLastPacket(Timing t,U received){return t.first-received;}
}
