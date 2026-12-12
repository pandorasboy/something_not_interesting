#pragma once
#include "gt403/allocator_families.hpp"
namespace gt403::AvatarClothingEndFamiliesModel {
using namespace AllocatorFamiliesModel;
using Dispatch=std::array<U,3>;
inline std::vector<Dispatch> EndBeforeDispatch(Bytes& object,U receiver,U avatar,U target){
 if(object.size()!=64||!receiver||!target)throw std::invalid_argument("fixture");
 Put(object,24,avatar);
 if(!avatar)return {};
 return {{target,receiver,avatar}};
}
}
