#pragma once
#include "gt403/game_state.hpp"
#include <array>
namespace gt403::GameRespawnModel {
using GameStateModel::U;
using GameStateModel::Timing;
using GameStateModel::from_bits;
using Respawn=std::array<U,20>;
inline Respawn RespawnWithoutParticles(U item,U px,U py,Respawn r){
    for(unsigned i=0;i<7;++i)r[i]=0;
    r[7]=r[8]=0x3c23d70au;if(item==0x12d4)r[9]=1;
    for(unsigned i=10;i<16;++i)r[i]=0;
    r[16]=px;r[17]=py;r[18]=r[19]=0;return r;
}
inline Respawn OnGotNonDeathPacket(U action,U item,U px,U py,Respawn r){
    return action==6?RespawnWithoutParticles(item,px,py,r):r;
}
inline U GetCachedCustomizedPunchInfo(){return 1;}
inline U CustomizedPunchDisappearWeapon(U byte){return byte;}
inline std::array<U,2> CanMessageT4(Timing t,U deadline,float interval,float jitter){
    if(deadline>t.now())return {deadline,0};
    return {t.now()+U(std::int32_t(interval-.5f*jitter)),1};
}
}
