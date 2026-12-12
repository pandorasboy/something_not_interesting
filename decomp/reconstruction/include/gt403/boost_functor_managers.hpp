#pragma once
#include "gt403/bulk_shared_families.hpp"
#include <algorithm>
namespace gt403::BoostFunctorManagersModel {
using namespace BulkSharedFamiliesModel;
inline void ManageSmallFunctor(const Bytes& src,Bytes& dst,const Bytes& query,U op,U src_at,U query_at,U name_at,U tag_at,U type_at,const String& tag,const String& name){
 if(op<2){std::copy_n(src.begin(),24,dst.begin());return;}
 if(op==4){Put(dst,0,8,type_at);Put(dst,8,2,0);return;}
 if(op!=3)return;
 if(Load(dst,0,8)!=query_at||Load(query,8,8)!=name_at||tag.empty()||name.empty()||tag.back()!=0||name.back()!=0)throw std::invalid_argument("query");
 auto first=name.begin();if(*first==42){++first;++name_at;}
 const bool match=name_at==tag_at||std::equal(first,name.end(),tag.begin(),tag.end());
 Put(dst,0,8,match?src_at:0);
}
}
