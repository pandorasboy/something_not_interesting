#pragma once
#include "gt403/smartptr_assignment_families.hpp"
namespace gt403::JobPairAssignmentModel {
using namespace SmartPtrAssignmentFamiliesModel;
inline U AssignPair(Bytes& self,const Bytes& source,Controls& blocks,const std::array<U,2>& ptr,U base){
 Put(self,0,8,Load(source,0,8));
 Bytes handle{},src{};
 Put(handle,0,8,Load(self,8,8));Put(src,0,8,Load(source,8,8));
 if(Assign(handle,src,blocks,ptr,base+8)!=base+8)throw std::invalid_argument("handle");
 Put(self,8,8,Load(handle,0,8));return base;
}
}
