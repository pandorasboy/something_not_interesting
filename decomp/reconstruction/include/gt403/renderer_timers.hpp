#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::RendererTimersModel {
using U=std::uint64_t;using W=std::uint32_t;
using GameStateModel::from_bits;using GameStateModel::to_bits;
using Input=std::array<U,36>;
using Result=std::array<U,17>;
inline W SignedMotionTimer(W timer,W delta,bool moving){
    const bool reset=moving?bool(timer&0x80000000u):timer>0&&timer<0x80000000u;
    return (reset?0u:timer)+(moving?delta:0u-delta);
}
inline void WeirdRenderObjectUpdate(Result& r,W delta,bool moving){r[4]=SignedMotionTimer(W(r[4]),delta,moving);}
inline void HarvestShawlUpdate(Result& r,W delta,W tick,bool moving){
    const W timer=r[5];const bool reset=moving?bool(timer&0x80000000u):timer>0&&timer<0x80000000u;
    if(reset){r[8]=r[9]=0;r[10]=tick;}r[5]=SignedMotionTimer(timer,delta,moving);
}
inline void PunchChargeUpdate(Result& r,W action,W code,W expected,W delta,W tick){
    if(action==4&&code==expected){r[3]=(U(tick)*0x51eb851fULL>>37)&1;r[6]=0x43fa0000u;}
    else{const float remain=from_bits(W(r[6]))-float(delta);r[6]=remain>0?to_bits(remain):0;}
}
inline void BunnyEarMagnifyingGlassUpdate(Result& r,W action,W code,W delta,W tick){PunchChargeUpdate(r,action,code,0xc4,delta,tick);}
inline void PrimordialJadeSpearUpdate(Result& r,W action,W code,W delta,W tick){PunchChargeUpdate(r,action,code,0xdb,delta,tick);}
inline void GregTheOctopusUpdateBeforeParticleTrigger(Result& r,W delta,W denominator){
    const float before=from_bits(W(r[7]));if(before>0.25f)throw std::invalid_argument("particle trigger");
    r[7]=to_bits(before+float(delta)/from_bits(denominator));
}
inline void STPTheRunawayUpdateInlineClothing(Result& r,W first,W second,const Input& v){
    if(first==0x2740)return;
    if(second==0x1896||second==0xd88){r[11]=r[13]=0;}
    else for(unsigned i=0;i<4;++i)r[11+i]=v[32+i];
}
inline void LilGrowPeepsBlasterUpdateWithoutPulse(Result& r,W action,W coefficient){
    if(action>5||action==3)return;
    r[16]=0xc28c0000u;
    if(action==4){r[15]=0xc2b40000u;r[16]=coefficient;}
}
inline Result Evaluate(U kind,const Input& v){
    const W tick=v[2]?v[0]:v[1],flags=v[3],count=v[4],n2=v[5],divisor=v[7],action=v[8],delta=v[14],timer=v[15];
    const bool present=v[9],ground=v[10],blocked=v[11],moving=!ground||from_bits(W(v[12]))!=0;
    Result r={v[16],v[17],v[6],v[18],timer,timer,v[19],v[20],v[23],v[24],v[25],v[26],v[27],v[28],v[29],v[30],v[31]};
    const auto frame=[&](W c){return RendererStateModel::Frame(tick,divisor,c);};
    if(flags&1u){if(!r[2])r[2]=count;if(r[2]&&r[2]<0x80000000u)r[0]=frame(W(r[2]));}
    if(flags&32u)r[1]=frame(n2);
    if(!present)return r;
    switch(kind){
        case 0:WeirdRenderObjectUpdate(r,delta,moving);break;
        case 1:HarvestShawlUpdate(r,delta,tick,moving);break;
        case 2:BunnyEarMagnifyingGlassUpdate(r,action,W(v[13]),delta,tick);break;
        case 3:PrimordialJadeSpearUpdate(r,action,W(v[13]),delta,tick);break;
        case 4:if(action==4&&!blocked)GregTheOctopusUpdateBeforeParticleTrigger(r,delta,W(v[32]));break;
        case 5:if(!blocked)STPTheRunawayUpdateInlineClothing(r,W(v[21]),W(v[22]),v);break;
        case 6:if(!blocked)LilGrowPeepsBlasterUpdateWithoutPulse(r,action,W(v[33]));break;
        default:throw std::invalid_argument("renderer timer model");
    }
    return r;
}
}
