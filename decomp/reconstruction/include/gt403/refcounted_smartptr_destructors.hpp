#pragma once
#include "gt403/allocator_families.hpp"
namespace gt403::RefcountedSmartptrDestructorsModel {
using namespace AllocatorFamiliesModel;
inline void DecRef(Bytes& obj){
 U count=Get(obj,8,4);if(count<2||count>0x7fffffff)throw std::invalid_argument("nonterminal count");Put(obj,8,count-1,4);
}
inline void Destroy(Bytes& obj,Bytes& control,U field,U initial,U final){
 if(obj.size()!=128||control.size()!=32||(field!=16&&field!=24)||Get(obj,0)!=initial||!initial||!final)throw std::invalid_argument("receiver");
 U p=Get(obj,field);if(p&&p!=0x900100)throw std::invalid_argument("control");
 Put(obj,0,initial);Put(obj,field,0);if(p)DecRef(control);Put(obj,0,final);
}
}
