#pragma once
#include "gt403/allocator_families.hpp"
namespace gt403::VectorDeallocationFamiliesModel {
using namespace AllocatorFamiliesModel;
inline Result Deallocate(State& s,U bias,U size,U wide,U align,U type,U category,U heap,bool success,bool active,bool reentrant){
 if(!Get(s.handle,0)){if(active||success)throw std::invalid_argument("null guard");return {};}
 if(!active||success)throw std::invalid_argument("live deallocation");
 return Execute(s,1,bias,size,wide,align,type,category,heap,false,true,reentrant);
}
}
