#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::RendererVirtualModel {
using U=std::uint64_t;using W=std::uint32_t;
using GameStateModel::from_bits;using GameStateModel::to_bits;
using Bytes=std::array<unsigned,160>;
using Input=std::array<U,37>;
using Result=std::array<U,8>;
inline void Put(Bytes& b,unsigned off,U value,unsigned n){
    for(unsigned i=0;i<n;++i)b.at(off+i)=unsigned((value>>(8*i))&255);
}
inline void EndClothingParticles(Bytes& b,const Input& x){
    Put(b,4,0,1);Put(b,0x70,0,4);Put(b,0x98,0,4);
    Put(b,0x18,0x100000000ULL,8);Put(b,0x5c,0x3f8000003f800000ULL,8);
    Put(b,0x70,0,4);Put(b,0x2c,0,1);Put(b,0x24,0,1);
    Put(b,0x28,0,4);Put(b,0x20,0,4);Put(b,8,0,8);Put(b,16,0,8);
    Put(b,0x39,0,8);Put(b,0x34,0,8);Put(b,0x30,0,4);
    Put(b,0x74,0,2);Put(b,0x80,0,2);Put(b,0x84,0,8);Put(b,0x64,0,4);
    Put(b,0x78,0x3f800000u,8);Put(b,0x90,0,8);
    for(unsigned i=0;i<4;++i)Put(b,0x44+4*i,x[33+i],4);
}
inline bool TSEDIsAllowed(const Input& x){return x[8]&&!(x[10]&1)&&!(x[11]&1)&&!(x[13]&0x40000);}
inline bool IsTransformed(W w,W y){return (w&(0x40u|0x9c0c00u|0x200000u))||(y&0x80000u);}
inline bool SakuraIsPunch(const Input& x){return x[8]&&!(x[11]&1)&&x[9]==4&&!IsTransformed(W(x[13]),W(x[12]));}
inline bool YingYangIsAllowed(const Input& x){return !(x[11]&1)&&x[15]!=0x2740;}
inline W Timer(W value,W delta,W coefficient){
    return to_bits(from_bits(value)+float(delta)/from_bits(coefficient));
}
inline Result Evaluate(U kind,const Input& x,Bytes& b){
    Result r={x[5],x[6],x[4],x[19],x[20],x[21],x[22],0};
    if(kind==5){r[7]=TSEDIsAllowed(x);return r;}
    if(kind==6){r[7]=YingYangIsAllowed(x);return r;}
    if(x[1]&1){if(!r[2])r[2]=x[2];if(r[2]&&r[2]<0x80000000u)r[0]=RendererStateModel::Frame(x[0],x[7],r[2]);}
    if(x[1]&32)r[1]=RendererStateModel::Frame(x[0],x[7],x[3]);
    if(!x[8])return r;
    if(kind==0){
        if(x[14]!=x[16]||(x[12]&0x400)|| (x[11]&1))EndClothingParticles(b,x);
    }else if(kind==1)r[7]=TSEDIsAllowed(x);
    else if(kind==2){if(!SakuraIsPunch(x))r[6]=0xc2b40000u;}
    else if(kind==3){if(!(x[11]&1)&&x[9]==4&&x[17]==0x7e)r[3]=Timer(W(r[3]),W(x[18]),W(x[23]));}
    else if(kind==4){
        if(YingYangIsAllowed(x)){r[4]=Timer(W(r[4]),W(x[18]),W(x[23]));r[5]=Timer(W(r[5]),W(x[18]),W(x[23]));}
    }else throw std::invalid_argument("kind");
    return r;
}
}
