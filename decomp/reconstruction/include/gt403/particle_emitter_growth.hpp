#pragma once
#include "gt403/particle_settings_copy.hpp"
#include "gt403/particle_vector_growth.hpp"
namespace gt403::ParticleEmitterGrowthModel {
using namespace ParticleSettingsCopyModel;
inline void Evaluate(Bytes& dst,const Bytes& src,Both& old,Both& fresh,const Both& s,Counts& counts,Two ns,const Two& sizes,const Two& caps,const Two& oldptr,const Two& ptr,const std::array<U,3>& controls){
 if(dst.size()!=0x288||src.size()!=dst.size()||(sizes[0]<=caps[0]&&sizes[1]<=caps[1]))throw std::invalid_argument("growth domain");
 auto copy=[&](U o,U n){for(U i=0;i<n;++i)dst.at(o+i)=src.at(o+i);};
 for(auto r:std::array<std::array<U,2>,7>{{{0,0x14},{0x18,0x55},{0x70,0x5d},{0xd0,0x19},{0xec,0x5e},{0x14c,9},{0x158,0x33}}})copy(0xa0+r[0],r[1]);
 for(auto r:std::array<std::array<U,2>,6>{{{0,6},{8,0x39},{0x44,0x3e},{0x84,0x18},{0x260,1},{0x264,0x20}}})copy(r[0],r[1]);
 for(unsigned j=0;j<2;++j){
   U at=0x230+24*j;
   if(sizes[j]>caps[j]){
     auto r=ParticleVectorGrowthModel::Grow(s[j],old[j],counts,ns[j],sizes[j],caps[j],oldptr[j],ptr[j],controls);
     old[j]=r.old;fresh[j]=r.fresh;counts=r.counts;
     for(unsigned k=0;k<3;++k)Put(dst,at+8*k,r.pointers[k]);
   }else{
     Assign(old[j],s[j],counts,ns[j],sizes[j],caps[j],controls,false);Put(dst,at+8,oldptr[j]+ns[j]*16);
   }
 }
}
}
