#pragma once
#include "gt403/smartptr_assignment_families.hpp"
#include <algorithm>
namespace gt403::TwoStringNotificationAssignmentModel {
using namespace SmartPtrAssignmentFamiliesModel;
using EventBytes=std::array<std::uint8_t,48>;
inline U AssignEvent(EventBytes& self,const EventBytes& source,Controls& blocks,const std::array<U,2>& ptr,U base,bool direct){
 unsigned shift=direct?0:8,scalar=shift+12;
 std::copy_n(source.begin()+scalar,4,self.begin()+scalar);
 for(unsigned field:{shift+16,shift+24}){
  Bytes handle{},src{};
  std::copy_n(self.begin()+field,8,handle.begin());std::copy_n(source.begin()+field,8,src.begin());
  if(Assign(handle,src,blocks,ptr,base+field)!=base+field)throw std::invalid_argument("handle");
  std::copy_n(handle.begin(),8,self.begin()+field);
 }
 if(!direct)std::copy_n(source.begin()+40,8,self.begin()+40);
 return base;
}
}
