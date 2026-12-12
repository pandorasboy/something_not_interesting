#pragma once
#include "gt403/particle_v2_state.hpp"
#include <cmath>
namespace gt403::ParticleRandomShrinkModel {
using namespace ParticleV2StateModel;
inline W RangeFromRandResponse(W lo,W hi,W scale,W response){
 if(response>0x7fffffff)throw std::invalid_argument("rand response");
 float r=static_cast<float>(response)*from_bits(scale);
 return to_bits((from_bits(hi)-from_bits(lo))*r+from_bits(lo));
}
inline void UpdateRandomShrinkFromRandResponse(Bytes& a,W threshold,W minimum,W scale,W response){
 float age=from_bits(W(Get(a,0x2c,4)));
 if(age<=from_bits(threshold))return;
 float life=from_bits(W(Get(a,0x17c,4)));
 if(!(life>0)||!std::isfinite(life))throw std::invalid_argument("positive finite lifetime");
 W r=RangeFromRandResponse(minimum,to_bits((life-age)/life),scale,response);
 W out=to_bits(std::fmax(from_bits(r),from_bits(minimum)));
 Put(a,0x25c,out,4);Put(a,0x260,out,4);
}
}
