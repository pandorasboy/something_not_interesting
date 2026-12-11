#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::RendererWingsModel {
using U=std::uint64_t;using W=std::uint32_t;
using GameStateModel::from_bits;
using Input=std::array<U,27>;
using Result=std::array<U,55>;
inline Result Evaluate(U root,U seed,U kind,const Input& v){
    const W t=v[2]?v[0]:v[1],flags=v[3],oldcount=v[4],n2=v[5],divisor=v[7],action=v[8];
    const bool ground=v[9],linked=v[10],present=v[11],blocked=v[15];
    const float vx=from_bits(W(v[12])),vy=from_bits(W(v[13])),phase=from_bits(W(v[14]));
    const W avcode=v[16],off2=v[19];
    std::array<W,4> counts={W(v[23]),W(v[24]),W(v[25]),W(v[26])};
    Result r{};r[0]=v[20];r[1]=v[21];r[2]=v[6];r[3]=oldcount;r[4]=v[17];r[5]=v[18];r[6]=v[22];
    for(unsigned j=0;j<48;++j)r[7+j]=W((seed+11)*0x4050607ULL+j*0x1020304ULL);
    const auto frame=[&](U count){return RendererStateModel::Frame(t,divisor,W(count));};
    const auto copy=[&](unsigned i){
        r[3]=counts[i];if(r[3]>24)throw std::invalid_argument("vector capacity");
        for(unsigned j=0;j<2*r[3];++j)r[7+j]=W((seed+1)*0x1020304ULL+j*0x80001001ULL+(i+1)*0x314159ULL);
    };
    const auto base=[&](){
        if(flags&1u){if(!r[2])r[2]=kind==12?oldcount:r[3];if(r[2]&&r[2]<0x80000000u)r[0]=frame(r[2]);}
        if(flags&32u)r[1]=frame(n2);
    };
    const auto recalc=[&](){r[2]=r[3];if(r[3])r[0]=frame(r[3]);};
    switch(kind){
        case 0:case 1:copy(ground?0:vy<=0?2:linked?1:kind==1?3:0);base();break;
        case 2:base();if(present)copy(ground?0:1);break;
        case 3:case 4:if(kind==3)base();if(present){copy(action==2?0:1);recalc();if(kind==4&&r[3])base();}break;
        case 5:base();if(present){const unsigned i=ground||vy==0?0:1;copy(i);if(i==0)r[4]=1;recalc();}break;
        case 6:case 8:base();copy(ground?0:1);r[0]=ground?frame(r[3]):W(std::int32_t(phase));break;
        case 7:if(root==0x11b404c)base();if(present){if(root==0x11a9230)base();copy(ground?0:1);recalc();}break;
        case 9:{unsigned i=action==4?1:(vx!=0||vy!=0)?2:0;copy(i);r[2]=counts[i];base();break;}
        case 10:base();r[2]=action==0?1:action==2?n2:action==4?counts[0]:oldcount;if(r[2])r[0]=frame(r[2]);break;
        case 11:base();if(present){if(n2)r[5]=blocked?off2:0;r[0]=W(frame(r[2])+r[5]);}break;
        case 12:if(present){copy(action==4&&avcode==0xa0?1:0);if(r[3]){r[6]=frame(r[3]);base();}}break;
        default:throw std::invalid_argument("renderer wing model");
    }
    return r;
}
}
