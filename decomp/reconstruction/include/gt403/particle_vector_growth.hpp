#pragma once
#include "gt403/particle_vector_copy.hpp"
namespace gt403::ParticleVectorGrowthModel {
using namespace ParticleVectorModel;
struct Result {std::array<U,3> pointers{};Entries fresh{},old{};Counts counts{};};
inline Result Grow(const Entries& src,const Entries& old,Counts counts,U n,U size,U cap,U oldptr,U fresh,const std::array<U,3>& controls){
 if(n>cap||cap>=size||size>4||!fresh||fresh%16||(!cap)!=(!oldptr)||oldptr==fresh)throw std::invalid_argument("growth domain");
 auto copied=ParticleVectorCopyModel::Copy(src,counts,size,fresh,controls);
 Result r{copied.pointers,copied.entries,old,copied.counts};
 for(U i=0;i<n;++i){
   U c=old[i][1];if(!c)continue;
   bool found=false;for(unsigned k=0;k<3;++k)if(c==controls[k]){if(r.counts[k]<=1)throw std::invalid_argument("terminal release");--r.counts[k];found=true;break;}
   if(!found)throw std::invalid_argument("unknown control");
 }
 return r;
}
}
