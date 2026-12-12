#pragma once
#include "gt403/allocator_families.hpp"
namespace gt403::AllocationGrowthFamiliesModel {
using namespace AllocatorFamiliesModel;
inline Result ContainerAllocate(State& s,U bias,U count,U stride,U heap,bool success,bool reentrant){
 if(stride!=8&&stride!=16&&stride!=48)throw std::invalid_argument("stride");
 const U wide=count*stride,size=wide&0xffffffff;
 return Execute(s,0,bias,size,wide,4,0,0x40c00000,heap,success,size!=0,reentrant);
}
inline Result VectorAllocate(State& s,U bias,U count,U stride,U heap,bool success,bool reentrant){
 if(!count){if(success)throw std::invalid_argument("zero vector");return {};}
 return ContainerAllocate(s,bias,count,stride,heap,success,reentrant);
}
}
