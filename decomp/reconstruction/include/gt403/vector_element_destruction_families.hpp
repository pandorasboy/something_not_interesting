#pragma once
#include "gt403/vector_base_destruction_families.hpp"
namespace gt403::VectorElementDestructionFamiliesModel {
using namespace VectorBaseDestructionFamiliesModel;
inline Result DestroyRange(State& s,U stride,U target){
 if(s.handle.size()!=24||!stride||!target)throw std::invalid_argument("fixture");
 U start=Get(s.handle,0),end=Get(s.handle,8),cap=Get(s.handle,16);
 if(end<start||cap<end||(end-start)%stride||(cap-start)%stride||(end-start)/stride>4||(!start&&(end||cap)))throw std::invalid_argument("pointer interval");
 Result r;for(U p=start;p<end;p+=stride)r.events.push_back({6,0xb00100,p,target,0});
 return r;
}
inline Result DestroyVector(State& s,U bias,U stride,U heap,bool reentrant,U target){
 auto r=DestroyRange(s,stride,target);auto base=Destroy(s,bias,stride,heap,reentrant);
 r.events.insert(r.events.end(),base.events.begin(),base.events.end());return r;
}
}
