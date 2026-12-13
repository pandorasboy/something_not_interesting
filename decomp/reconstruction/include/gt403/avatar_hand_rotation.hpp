#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
namespace gt403::AvatarHandRotationModel {
using W=std::uint32_t;
using Pair=std::array<float,2>;
using Event=std::array<W,3>;
inline float Float(W x){float y;std::memcpy(&y,&x,4);return y;}
inline W Bits(float x){W y;std::memcpy(&y,&x,4);return y;}
inline Pair Calculate(unsigned kind,unsigned flag,float angle,const Pair& base,
    const Pair& offset,const Pair& scale,std::array<float,4> params,
    const std::array<float,6>& literal,const std::array<Event,4>& calls){
    if(kind>1||flag>1)throw std::invalid_argument("fixture domain");
    if(kind){params[2]=-7.0f;params[3]=-12.0f;}
    const float sign=flag?-1.0f:1.0f;
    Pair result{base[0]+(sign*params[2]+offset[0])*scale[0],
                base[1]+(params[3]+offset[1])*scale[1]};
    const float a=literal[0],range=literal[1],wrap=literal[2],radian=literal[3],degrees=literal[4],other=literal[5];
    float theta=sign*angle+a;
    if(theta<0.0f)theta+=range;
    if(!(theta<range))theta+=wrap;
    auto apply=[&](unsigned index,float radians,float length){
        if(calls[index][0]!=0||calls[index+1][0]!=1||calls[index][1]!=Bits(radians)||calls[index+1][1]!=Bits(radians))
            throw std::invalid_argument("trigonometric boundary argument");
        // Host trig returns are explicit injected fixture values, not Android libm.
        result[0]+=(Float(calls[index][2])*length)*scale[0];
        result[1]+=(Float(calls[index+1][2])*length)*scale[1];
    };
    apply(0,(theta*radian)/degrees,params[0]);
    float second=(flag?a:other)+theta;
    if(!(second<range))second+=wrap;
    if(second<0.0f)second+=range;
    apply(2,(second*radian)/degrees,params[1]);
    return result;
}
}
