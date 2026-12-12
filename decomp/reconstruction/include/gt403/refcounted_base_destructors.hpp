#pragma once
#include "gt403/allocator_families.hpp"
namespace gt403::RefcountedBaseDestructorsModel {
using namespace AllocatorFamiliesModel;
inline void Destroy(Bytes& obj,const std::vector<U>& points){
 if(obj.size()!=128||points.empty()||points.size()>3||Get(obj,0)!=points.front())throw std::invalid_argument("receiver");
 for(U p:points){if(!p||(p&7))throw std::invalid_argument("vptr");Put(obj,0,p);}
}
}
