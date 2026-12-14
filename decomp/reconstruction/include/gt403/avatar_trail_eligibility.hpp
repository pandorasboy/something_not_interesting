#pragma once
#include <cmath>
#include <cstdint>
namespace gt403::AvatarTrailEligibilityModel {
inline bool CanEmit(bool present,float x,float y,std::uint8_t flag1,std::uint8_t flag2){
 if(!present)return false;
 const float length=std::sqrt(x*x+y*y);
 return length>0.0f && !(flag1&1) && !flag2;
}
}
