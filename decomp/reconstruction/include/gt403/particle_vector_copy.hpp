#pragma once
#include "gt403/particle_vector.hpp"
namespace gt403::ParticleVectorCopyModel {
using namespace ParticleVectorModel;
struct CopyResult { std::array<U,3> pointers{}; Entries entries{}; Counts counts{}; };
inline CopyResult Copy(const Entries& src, Counts counts, U n, U fresh,const std::array<U,3>& controls){
 if(n>4 || (n && (!fresh || fresh%16)))throw std::invalid_argument("bounded fresh allocation");
 CopyResult r{};r.counts=counts;
 if(!n)return r;
 r.pointers={fresh,fresh+n*16,fresh+n*16};
 for(U i=0;i<n;++i){
   r.entries[i]=src[i];U c=src[i][1];if(!c)continue;
   bool found=false;for(unsigned k=0;k<3;++k)if(c==controls[k]){++r.counts[k];found=true;break;}
   if(!found)throw std::invalid_argument("control");
 }
 return r;
}
inline CopyResult CopyCurveVector(const Entries& s,Counts c,U n,U d,const std::array<U,3>& p){return Copy(s,c,n,d,p);}
inline CopyResult CopyAnimationVector(const Entries& s,Counts c,U n,U d,const std::array<U,3>& p){return Copy(s,c,n,d,p);}
}
