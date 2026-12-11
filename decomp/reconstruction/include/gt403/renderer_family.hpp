#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cmath>
#include <cstdint>
#include <stdexcept>
namespace gt403::RendererFamilyModel {
using U=std::uint64_t;using W=std::uint32_t;
using GameStateModel::from_bits;
using GameStateModel::to_bits;
using Input=std::array<U,46>;
using Result=std::array<U,30>;
inline std::int64_t signed32(U x){return x&0x80000000u?std::int64_t(x)-0x100000000LL:std::int64_t(x);}
inline Result Evaluate(U kind,const Input& v){
    const W t0=v[0],t1=v[1],flags=v[3],count=v[4],n2=v[5],action=v[8],item=v[16],avflags=v[17],avatarflags=v[18];
    const W tick=v[2]?t0:t1;
    const bool present=v[9],ground=v[11],blocked=v[12];
    const float moving=from_bits(W(v[10])),phase=from_bits(W(v[23]));
    const W initbyte=v[13],rowbyte=v[20],itemdiv=v[21],statcount=v[24],aux=v[25];
    Result r{};r[0]=v[14];r[1]=v[15];r[2]=v[6];r[3]=v[7];r[4]=v[19];r[5]=v[22];
    r[6]=v[26];r[7]=v[27];r[8]=0xd00100;r[9]=v[23];
    for(unsigned i=0;i<4;++i)r[10+i]=v[42+i];
    for(unsigned i=0;i<16;++i)r[14+i]=v[26+i];
    const auto base=[&](){
        if(flags&1u){if(!r[2])r[2]=count;if(r[2]&&r[2]<0x80000000u)r[0]=RendererStateModel::Frame(tick,W(r[3]),W(r[2]));}
        if(flags&32u)r[1]=RendererStateModel::Frame(tick,W(r[3]),n2);
    };
    switch(kind){
      case 0:if(present)base();break;
      case 1:if(present&&!blocked)base();break;
      case 2:r[3]=action==4?100:200;base();break;
      case 3:base();r[0]=1u^((avatarflags>>22)&1u);break;
      case 4:case 5:base();break;
      case 6:if(present)r[2]=moving!=0.f&&ground?count:1;base();break;
      case 7:base();r[5]=action==4?initbyte:0;break;
      case 8:base();if(action!=2&&!blocked)for(unsigned i=10;i<14;++i)r[i]=0;break;
      case 9:base();if(present)r[0]=(action==4&&count>1)?1:0;break;
      case 10:base();if(present){if(signed32(r[0])>=count)r[0]=0;if(signed32(r[1])>=n2)r[1]=0;}break;
      case 11:base();if(item==0x148e){constexpr std::array<W,4> colors{0xff40ffffu,0xff407fffu,0x7fffffffu,0x7fff40ffu};
          for(unsigned i=0;i<4;++i)if(avflags&(W(1)<<(28+i)))r[4]=colors[i];}break;
      case 12:r[3]=present&&action==4?aux:itemdiv;base();break;
      case 13:{base();const W i=(v[7]?t0/W(v[7]):0)&3u;r[6]=v[26+2*i];r[7]=v[27+2*i];break;}
      case 14:r[8]=action==2?0x1f1cc30:0x1f1cc18;r[2]=statcount;base();break;
      case 15:if(present){base();if(count){if(r[0]>=count)throw std::invalid_argument("frame bound");r[14+2*r[0]]=rowbyte+unsigned(action==4);}}break;
      case 16:if(present)base();break;
      case 17:if(count&&signed32(r[0])<count){if(std::abs(moving)<=from_bits(aux)&&!ground)r[0]=W(std::int32_t(phase));else r[9]=0x4079999au;}base();break;
      default:throw std::invalid_argument("renderer family operation");
    }
    return r;
}
}
