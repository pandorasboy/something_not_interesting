#pragma once
#include <array>
#include <cmath>
#include <cstdint>
namespace gt403::AvatarSittingCustomModel {
using Pair=std::array<float,2>;
inline Pair Calculate(bool flag,bool present,bool face,unsigned item,Pair base,const std::array<float,4>& r,float scale,float grid,float reciprocal){
 if(!flag||!present)return base;
 const float xcenter=(r[0]+r[2])*0.5f,ycenter=(r[1]+r[3])*0.5f;
 const float x=std::floor((r[2]-r[0])*0.5f+static_cast<float>(static_cast<int>(xcenter*reciprocal))*grid);
 const float y=std::floor((r[3]-r[1])*0.5f+static_cast<float>(static_cast<int>(ycenter*reciprocal))*grid);
 Pair p{(10.0f-static_cast<float>(face)*8.0f)*scale+x,(y-2.0f)+10.0f};
 switch(item){
  case 0x28c:p[0]+=(face?6.0f:-6.0f);break;
  case 0x2f1a:p[0]+=(face?6.0f:-4.0f);p[1]+=3.0f;break;
  case 0x2f1c:p[0]+=(face?2.5f:-2.5f);p[1]+=2.0f;break;
  case 0xda:case 0x1160:case 0x1e3a:case 0x2306:case 0x23a8:case 0x2a18:p[1]+=1.0f;break;
  case 0x1142:case 0x1812:case 0x1814:case 0x181e:case 0x183e:case 0x2cfc:p[1]+=2.0f;break;
  case 0x23ec:p[1]+=5.0f;break;
  case 0x18b4:p[1]+=6.0f;break;
  case 0x2a90:case 0x2d08:p[1]+=8.0f;break;
  case 0x2b30:p[1]-=7.0f;break;
 }
 return p;
}
}
