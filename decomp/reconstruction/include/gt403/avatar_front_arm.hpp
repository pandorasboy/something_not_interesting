#pragma once
#include "gt403/avatar_hand_rotation.hpp"
namespace gt403::AvatarFrontArmModel {
using namespace AvatarHandRotationModel;
inline Pair Calculate(unsigned flag,float angle,const Pair& base,const Pair& offset,
    const Pair& scale,const std::array<float,6>& literal,const std::array<Event,4>& calls){
    if(flag>1)throw std::invalid_argument("fixture facing");
    const float sign=flag?-1.0f:1.0f;
    Pair result{base[0]+(sign*-7.0f+offset[0])*scale[0],
                base[1]+(-14.0f+offset[1])*scale[1]};
    const float a=literal[0],range=literal[1],wrap=literal[2],radian=literal[3],degrees=literal[4],other=literal[5];
    float theta=sign*angle+a;
    if(theta<0.0f)theta+=range;
    if(!(theta<range))theta+=wrap;
    auto apply=[&](unsigned index,float radians,float length){
        if(calls[index][0]!=0||calls[index+1][0]!=1||calls[index][1]!=Bits(radians)||calls[index+1][1]!=Bits(radians))
            throw std::invalid_argument("trigonometric boundary argument");
        result[0]+=length*Float(calls[index][2]);
        result[1]+=length*Float(calls[index+1][2]);
    };
    // V2 with both boolean arguments true uses the perpendicular scale
    // component for each segment. Preserve binary32 multiplication order.
    apply(0,(theta*radian)/degrees,8.0f*scale[1]);
    float second=(flag?a:other)+theta;
    if(!(second<range))second+=wrap;
    if(second<0.0f)second+=range;
    apply(2,(second*radian)/degrees,0.0f*scale[0]);
    return result;
}
}
