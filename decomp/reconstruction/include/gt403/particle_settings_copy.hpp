#pragma once
#include "gt403/particle_vector_copy.hpp"
#include <vector>
namespace gt403::ParticleSettingsCopyModel {
using namespace ParticleVectorModel;
using Bytes=std::vector<unsigned>;
using Both=std::array<Entries,2>;
using Two=std::array<U,2>;
inline void Put(Bytes& b,U o,U v){for(unsigned i=0;i<8;++i)b.at(o+i)=unsigned((v>>(8*i))&255);}
inline void Evaluate(bool emitter,Bytes& dst,const Bytes& src,Both& d,const Both& s,Counts& counts,Two ns,const Two& sizes,const Two& caps,const Two& ptr,const std::array<U,3>& controls){
 const U off=emitter?0xa0:0;
 if(dst.size()!=src.size()||dst.size()!=(emitter?0x288:0x1c0))throw std::invalid_argument("object extent");
 auto copy=[&](U o,U n){for(U i=0;i<n;++i)dst.at(o+i)=src.at(o+i);};
 for(auto r:std::array<std::array<U,2>,7>{{{0,0x14},{0x18,0x55},{0x70,0x5d},{0xd0,0x19},{0xec,0x5e},{0x14c,9},{0x158,0x33}}})copy(off+r[0],r[1]);
 if(emitter)for(auto r:std::array<std::array<U,2>,6>{{{0,6},{8,0x39},{0x44,0x3e},{0x84,0x18},{0x260,1},{0x264,0x20}}})copy(r[0],r[1]);
 for(unsigned j=0;j<2;++j){
   U at=off+0x190+24*j;
   if(emitter){Assign(d[j],s[j],counts,ns[j],sizes[j],caps[j],controls,false);Put(dst,at+8,ptr[j]+ns[j]*16);}
   else{
     auto r=ParticleVectorCopyModel::Copy(s[j],counts,sizes[j],ptr[j],controls);
     counts=r.counts;d[j]=r.entries;
     for(unsigned k=0;k<3;++k)Put(dst,at+8*k,r.pointers[k]);
   }
 }
}
}
