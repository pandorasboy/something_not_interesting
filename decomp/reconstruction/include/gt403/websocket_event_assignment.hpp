#pragma once
#include "gt403/smartptr_assignment_families.hpp"
#include <algorithm>
namespace gt403::WebsocketEventAssignmentModel {
using namespace SmartPtrAssignmentFamiliesModel;
using EventBytes=std::array<std::uint8_t,40>;
inline U AssignEvent(EventBytes& self,const EventBytes& source,Controls& blocks,const std::array<U,2>& ptr,U base){
 Bytes handle{},src{};
 std::copy_n(self.begin()+24,8,handle.begin());std::copy_n(source.begin()+24,8,src.begin());
 if(Assign(handle,src,blocks,ptr,base+24)!=base+24)throw std::invalid_argument("handle");
 std::copy_n(handle.begin(),8,self.begin()+24);
 std::copy_n(source.begin()+32,8,self.begin()+32);
 return base;
}
}
