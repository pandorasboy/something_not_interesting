#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::RendererClockDependenciesModel {
using U=std::uint64_t;using W=std::uint32_t;
using GameStateModel::from_bits;using GameStateModel::to_bits;
using Input=std::array<U,31>;
using Result=std::array<U,11>;
inline float DeltaSeconds(W d,W c){
    auto signed_value=d<0x80000000u?std::int64_t(d):std::int64_t(d)-0x100000000LL;
    return static_cast<float>(signed_value)/from_bits(c);
}
inline void PhoenixScarfAddParticlesBeforeEmission(Result& r,const Input& x){
    if(!x[8]||x[10]||x[11])return;
    const float before=from_bits(W(r[3]));
    if(!(before<from_bits(W(x[28]))))throw std::invalid_argument("particle emission excluded");
    r[3]=to_bits(before+DeltaSeconds(W(x[14]),W(x[29])));
}
inline void AmbuLanceUpdateTimer(Result& r,const Input& x){
    if(x[13]==1||x[13]==2||x[13]==4)return;
    const W action=x[9],prev=x[16];
    const float time=from_bits(W(r[4]))+DeltaSeconds(W(x[14]),W(x[29]));
    const bool reset=action==4?(time>from_bits(W(x[30]))||prev!=4):(time>2.5f||prev==4);
    r[4]=reset?0:to_bits(time);r[5]=action;
}
inline void AnimatedHoodLogicsUpdate(Result& r,const Input& x){
    if(!x[8]||!x[12])return;
    const W action=x[9],prev=x[17],tick=x[0],delay=x[21],limit=x[22];
    if(action){
        if(!prev)r[7]=tick;
        if(W(tick-W(r[8]))>delay)r[9]=W(tick-W(r[7]))>limit?2:1;
    }else{
        if(prev)r[8]=tick;
        if(W(tick-W(r[8]))>delay)r[9]=0;
    }
    r[6]=action;
}
inline Result Evaluate(U kind,const Input& x){
    Result r={x[5],x[6],x[4],x[15],x[26],x[16],x[17],x[18],x[19],x[20],0};
    if(kind==4){r[10]=x[27];return r;}
    if(kind==3){AnimatedHoodLogicsUpdate(r,x);return r;}
    if(kind==2&&!x[8])return r;
    if(kind!=1){
        if(x[1]&1){if(!r[2])r[2]=x[2];if(r[2]&&r[2]<0x80000000u)r[0]=RendererStateModel::Frame(x[0],x[7],r[2]);}
        if(x[1]&32)r[1]=RendererStateModel::Frame(x[0],x[7],x[3]);
    }
    if(kind<=1)PhoenixScarfAddParticlesBeforeEmission(r,x);
    else AmbuLanceUpdateTimer(r,x);
    return r;
}
}
