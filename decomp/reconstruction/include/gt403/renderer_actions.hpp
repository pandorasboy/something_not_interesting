#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cstdint>
#include <cmath>
#include <stdexcept>
namespace gt403::RendererActionsModel {
using U=std::uint64_t;using W=std::uint32_t;
using GameStateModel::from_bits;
using GameStateModel::to_bits;
using Input=std::array<U,33>;
using Result=std::array<U,11>;
inline Result Evaluate(U kind,const Input& v){
    const W tick=v[2]?v[0]:v[1],flags=v[3],count=v[4],n2=v[5],n3=v[6],n4=v[7],action=v[10];
    const W avcode=v[19],wantcode=v[20],actiontick=v[21],delta=v[22];
    const bool present=v[11],ground=v[12],linked=v[13],blocked=v[14];
    const float vx=from_bits(W(v[15])),vy=from_bits(W(v[16])),phase=from_bits(W(v[17]));
    Result r={v[24],v[25],v[8],v[9],v[26],v[27],v[23],v[28],v[29],v[30],v[31]};
    const auto frame=[&](U c){return RendererStateModel::Frame(tick,W(r[3]),W(c));};
    const auto base=[&](){if(flags&1u){if(!r[2])r[2]=count;if(r[2]&&r[2]<0x80000000u)r[0]=frame(r[2]);}if(flags&32u)r[1]=frame(n2);};
    switch(kind){
        case 0:base();if(present){r[2]=action==4?n4:n3;r[0]=!ground&&r[2]>1?1:action!=4&&vx==0?0:frame(r[2]);}break;
        case 1:base();r[5]=action==4&&avcode==wantcode;r[4]=r[5]?n2:count;r[0]=frame(r[4]);break;
        case 2:if(present){r[0]=action==4?(U(tick)*0x51eb851fULL>>36)&4:(U(tick)*0x51eb851fULL>>38)&3;base();}break;
        case 3:if(present){
            if(action==4){const W q=r[3]?actiontick/W(r[3]):0;r[0]=4u&~(q<<2);}
            else{r[0]=(r[3]?tick/W(r[3]):0)&3u;if(action)r[6]=0;else r[6]=to_bits(from_bits(W(r[6]))+float(delta)/from_bits(W(v[32])));}
            base();}break;
        case 4:
            r[5]=0;
            if(action==2){r[4]=0x1f1cb28;r[3]=100;base();r[0]=W(std::int32_t(phase));if(!r[0]&&v[18]==1)r[0]=1;}
            else{bool moving=std::abs(vx)>from_bits(W(v[32]));r[4]=moving?0x1f1cb10:0x1f1caf8;r[3]=moving?100:400;base();}
            break;
        case 5:case 6:base();if(present&&(kind==5||linked)){
            if(action||vx!=0||vy!=0||!ground||blocked){r[7]=tick;r[8]=0;r[9]=tick;if(action!=8)r[10]=0;}
            else if(W(tick-W(r[7]))>5000)throw std::invalid_argument("dance trigger outside domain");
        }break;
        default:throw std::invalid_argument("renderer action model");
    }
    return r;
}
}
