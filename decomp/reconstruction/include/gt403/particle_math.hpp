#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
namespace gt403::ParticleMathModel {
using W=std::uint32_t;
inline float From(W w){float v;std::memcpy(&v,&w,4);return v;}
inline W Bits(float v){W w;std::memcpy(&w,&v,4);return w;}
inline std::array<W,3> HSVToRGB(float h,float s,float v,float scale,float turn,float sixty){
 if(!(h>=0&&h<=720&&s>=0&&s<=1&&v>=0&&v<=1))throw std::invalid_argument("bounded HSV");
 if(s==0){W c=W(v*scale);return {c,c,c};}
 float sector=h<turn?h/sixty:0.f;
 int n=int(sector);float frac=sector-float(n);
 float p=(1.f-s)*v,q=(1.f-frac*s)*v,t=(1.f-(1.f-frac)*s)*v;
 std::array<float,3> rgb{};
 switch(n){
 case 0:rgb={v,t,p};break;case 1:rgb={q,v,p};break;case 2:rgb={p,v,t};break;
 case 3:rgb={p,q,v};break;case 4:rgb={t,p,v};break;case 5:rgb={v,p,q};break;
 default:throw std::invalid_argument("sector");
 }
 return {W(rgb[0]*scale),W(rgb[1]*scale),W(rgb[2]*scale)};
}
inline std::array<W,3> AngleBetweenPointsDegrees(W ax,W ay,W bx,W by,W response,W c180,W pi){
 return {Bits((From(response)*From(c180))/From(pi)),Bits(From(ay)-From(by)),Bits(From(ax)-From(bx))};
}
}
