#pragma once
#include "gt403/allocator_families.hpp"
namespace gt403::AsyncResultCopyFamiliesModel {
using namespace AllocatorFamiliesModel;
inline void CopyResult(Bytes& dst,const Bytes& src,Bytes& a,Bytes& b,U point){
 if(dst.size()!=128||src.size()!=128||a.size()!=32||b.size()!=32||!point||Get(src,0)!=point)throw std::invalid_argument("receiver");
 U x=Get(src,8),y=Get(src,16);if((x&&x!=0xa00100)||(y&&y!=0xb00100))throw std::invalid_argument("distinct controls");
 Put(dst,0,point);Put(dst,8,x);Put(dst,16,y);
 for(auto p:{std::pair<U,Bytes*>(x,&a),std::pair<U,Bytes*>(y,&b)})if(p.first){U n=Get(*p.second,8,4);if(!n||n>=0x7fffffff)throw std::invalid_argument("nonoverflow count");Put(*p.second,8,n+1,4);}
}
inline void CopyDerived(Bytes& dst,const Bytes& src,Bytes& a,Bytes& b,U point){CopyResult(dst,src,a,b,point);}
}
