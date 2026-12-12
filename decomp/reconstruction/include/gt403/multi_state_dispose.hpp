#pragma once
#include "gt403/scalar_state_dispose.hpp"
#include <vector>
namespace gt403::MultiStateDisposeModel {
using ScalarStateDisposeModel::Bytes;
using ScalarStateDisposeModel::U;
using ScalarStateDisposeModel::Load;
using ScalarStateDisposeModel::Put;
using Fields=std::vector<U>;
using Stores=std::vector<std::array<U,2>>;
inline Fields DestroyState(Bytes& a,const Fields& fields,const Stores& stores){
 if(fields.empty()||fields.size()>5||stores.empty()||stores.size()>4)throw std::invalid_argument("state domain");
 Fields freed;
 for(auto off:fields){
   if(!off||off%8||off+24>a.size())throw std::invalid_argument("pointer field");
   U p=Load(a,16+off);
   if(p)freed.push_back(p);
 }
 for(auto s:stores){
   if(s[0]%8||s[0]+24>a.size())throw std::invalid_argument("address point");
   for(auto off:fields)if(off==s[0])throw std::invalid_argument("overlap");
   Put(a,16+s[0],s[1]);
 }
 return freed;
}
inline Fields DisposeEmbedded(Bytes& a,const Fields& fields,const Stores& stores){return DestroyState(a,fields,stores);}
inline Fields InlineDispose(Bytes& a,const Fields& fields,const Stores& stores){return DestroyState(a,fields,stores);}
}
