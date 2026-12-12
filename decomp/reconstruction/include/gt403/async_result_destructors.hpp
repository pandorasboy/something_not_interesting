#pragma once
#include "gt403/refcounted_smartptr_destructors.hpp"
namespace gt403::AsyncResultDestructorsModel {
using namespace RefcountedSmartptrDestructorsModel;
inline void DestroyBase(Bytes& obj,Bytes& impl,U initial,U final,U impl_point){
 if(obj.size()!=128||impl.size()!=128||Get(obj,0)!=initial||Get(obj,8)!=0xa00100||Get(impl,0)!=impl_point||Get(impl,0x68)||!initial||!final||!impl_point)throw std::invalid_argument("receiver or parent");
 Put(obj,0,final);Put(obj,8,0);DecRef(impl);
}
inline void DestroyResult(Bytes& obj,Bytes& impl,Bytes& member,U initial,U final,U impl_point){
 if(member.size()!=32||Get(obj,0)!=initial)throw std::invalid_argument("result");
 U p=Get(obj,16);if(p&&p!=0x900100)throw std::invalid_argument("member control");
 Put(obj,0,initial);Put(obj,16,0);if(p)DecRef(member);
 DestroyBase(obj,impl,initial,final,impl_point);
}
}
