#pragma once
#include "gt403/vector_element_destruction_families.hpp"
namespace gt403::RefcountedVectorDestructorsModel {
using namespace VectorElementDestructionFamiliesModel;
inline Result Destroy(State& s,Bytes& prefix,U bias,U stride,U heap,bool reentrant,U target,U initial,U final){
 if(prefix.size()!=16||Get(prefix,0)!=initial||!initial||!final||(initial&7)||(final&7))throw std::invalid_argument("receiver");
 Put(prefix,0,initial);
 auto r=DestroyVector(s,bias,stride,heap,reentrant,target);
 Put(prefix,0,final);return r;
}
}
