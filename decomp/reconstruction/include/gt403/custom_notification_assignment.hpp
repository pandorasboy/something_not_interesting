#pragma once
#include "gt403/smartptr_assignment_families.hpp"
#include <algorithm>
namespace gt403::CustomNotificationAssignmentModel {
using namespace SmartPtrAssignmentFamiliesModel;
using EventBytes=std::array<std::uint8_t,104>;
inline U AssignEvent(EventBytes& self,const EventBytes& source,Controls& blocks,const std::array<U,2>& ptr,U base,unsigned kind){
 if(kind>2)throw std::invalid_argument("kind");
 auto field=[&](unsigned off){
  Bytes handle{},src{};
  std::copy_n(self.begin()+off,8,handle.begin());std::copy_n(source.begin()+off,8,src.begin());
  if(Assign(handle,src,blocks,ptr,base+off)!=base+off)throw std::invalid_argument("handle");
  std::copy_n(handle.begin(),8,self.begin()+off);
 };
 if(kind==2){field(8);std::copy_n(source.begin()+16,4,self.begin()+16);}
 else{
  for(unsigned off:{24U,40U,48U,56U,64U,80U})field(off+kind*8);
  if(kind==1)std::copy_n(source.begin()+96,8,self.begin()+96);
 }
 return base;
}
}
