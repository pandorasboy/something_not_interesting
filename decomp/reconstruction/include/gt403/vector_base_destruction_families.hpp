#pragma once
#include "gt403/allocation_extension_families.hpp"
namespace gt403::VectorBaseDestructionFamiliesModel {
using namespace AllocationExtensionFamiliesModel;
inline Result Destroy(State& s,U bias,U stride,U heap,bool reentrant){
 if(s.handle.size()!=24||!stride)throw std::invalid_argument("vector view");
 U start=Get(s.handle,0),end=Get(s.handle,8),cap=Get(s.handle,16);
 if(!start){if(end||cap)throw std::invalid_argument("null vector");return {};}
 if(end<start||cap<end||(end-start)%stride||(cap-start)%stride||cap-start>4096)throw std::invalid_argument("pointer interval");
 return Execute(s,1,bias,cap-start,cap-start,4,0,0x40c00000,heap,false,true,reentrant);
}
}
