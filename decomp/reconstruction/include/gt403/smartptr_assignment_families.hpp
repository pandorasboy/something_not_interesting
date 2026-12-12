#pragma once
#include "gt403/bulk_shared_families.hpp"
namespace gt403::SmartPtrAssignmentFamiliesModel {
using namespace BulkSharedFamiliesModel;
using Controls=std::array<Bytes,2>;
inline U Assign(Bytes& self,const Bytes& source,Controls& blocks,const std::array<U,2>& ptr,U base){
 U old=Load(self,0,8),next=Load(source,0,8);
 if(old==next)return base;
 auto index=[&](U p){if(p==ptr[0])return 0U;if(p==ptr[1])return 1U;throw std::invalid_argument("control");};
 if(next){auto& b=blocks[index(next)];U count=Load(b,8,4);if(count<1||count>=0x7fffffff)throw std::invalid_argument("source count");Put(b,8,4,count+1);}
 Put(self,0,8,next);
 if(old){auto& b=blocks[index(old)];U count=Load(b,8,4);if(count<2||count>0x7fffffff)throw std::invalid_argument("destination count");Put(b,8,4,count-1);}
 return base;
}
}
