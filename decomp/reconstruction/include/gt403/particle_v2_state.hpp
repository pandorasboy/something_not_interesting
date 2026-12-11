#pragma once
#include "gt403/game_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ParticleV2StateModel {
using U=std::uint64_t;using W=std::uint32_t;
using Bytes=std::array<unsigned,0x280>;using Pool=std::array<Bytes,4>;
using Strong=std::array<U,3>;using Links=std::array<std::array<U,6>,4>;
using Lengths=std::array<std::array<U,2>,4>;
using GameStateModel::from_bits;using GameStateModel::to_bits;
inline U Get(const Bytes& a,unsigned off,unsigned n){U v=0;for(unsigned i=0;i<n;++i)v|=U(a.at(off+i))<<(8*i);return v;}
inline void Put(Bytes& a,unsigned off,U v,unsigned n){for(unsigned i=0;i<n;++i)a.at(off+i)=unsigned((v>>(8*i))&255);}
inline void Zero(Bytes& a,unsigned off,unsigned n){for(unsigned i=0;i<n;++i)a.at(off+i)=0;}
inline void Reset(Bytes& a,Strong& count,const std::array<U,6>& links,const std::array<U,2>& lens,U constant){
 for(auto p:std::array<std::array<unsigned,2>,48>{{{0x80,8},{0x98,8},{0xb0,8},{0xe8,8},{0x68,16},{0x78,4},{0x8c,8},{0xa4,8},{0xc8,4},{0xcc,8},{0x88,1},{0xa0,1},{0xb8,1},{0xf0,2},{0x10c,2},{0xf4,8},{0x10e,1},{0x110,8},{0x118,4},{0x134,1},{0x144,4},{0x198,8},{0x1a0,2},{0x1b0,2},{0x1c8,1},{0x1a4,4},{0x140,2},{0x138,8},{0x1bc,1},{0x1d0,1},{0x148,2},{0x150,1},{0x160,4},{0x164,1},{0x168,8},{0x170,4},{0x154,8},{0x15c,1},{0x178,1},{0x190,8},{0x1f0,2},{0x1d9,2},{0x1db,1},{0x1d1,8},{0x1ec,4},{0x108,4},{0xfc,1},{0x1f2,1}}})Zero(a,p[0],p[1]);
 for(auto p:std::array<std::array<unsigned,2>,7>{{{0x100,2},{0x11c,4},{0x12c,2},{0x17c,1},{0xd8,4},{0x1a8,2},{0x1dc,2}}})for(unsigned i=0;i<p[1];++i)Put(a,p[0]+4*i,0x3f800000,4);
 Put(a,0x14c,2,4);Put(a,0xd4,1,1);Put(a,0x174,1,4);Put(a,0x1e4,constant,8);
 for(unsigned v=0;v<2;++v){
  if(lens[v]>3)throw std::invalid_argument("bounded vector");
  for(unsigned j=0;j<lens[v];++j){U c=links[v*3+j];if(c){if(c>3||count[c-1]<=1)throw std::invalid_argument("nonterminal");--count[c-1];}}
  unsigned o=0x1f8+v*0x18;Put(a,o+8,Get(a,o,8),8);
 }
 for(auto p:std::array<std::array<unsigned,2>,9>{{{0x8,4},{0x2c,4},{0x27c,4},{0x23c,8},{0x248,8},{0x23a,1},{0x238,2},{0x228,16},{0x60,8}}})Zero(a,p[0],p[1]);
 Put(a,0x250,1,4);
}
inline W Evaluate(U kind,Pool& p,Strong& count,const Links& links,const Lengths& lens,U constant,W n,W index,W type,const std::array<W,5>& q){
 if(kind>2||index>=4||(n>4&&n<0x80000000u))throw std::invalid_argument("domain");
 W selected=index;
 if(kind==2){
  selected=0xffffffffu;unsigned min=9999;
  if(n<0x80000000u)for(unsigned i=0;i<n;++i){
    if(!Get(p[i],0x23c,4)){selected=i;break;}
    unsigned pr=unsigned(Get(p[i],0x40,1));if(pr<min){min=pr;selected=i;}
  }
 }
 if(selected!=0xffffffffu){
  auto& a=p[selected];
  if(kind){
   Put(a,0x23c,type,4);Put(a,0xc,q[0],4);Put(a,0x10,q[1],4);Put(a,0x1c,q[2],4);Put(a,0x20,q[3],4);
   Zero(a,0x38,4);Zero(a,0x60,8);Put(a,0x40,100,1);Zero(a,0x14,8);
  }
  Reset(a,count,links[selected],lens[selected],constant);
 }
 return kind==2?selected:0;
}
inline W Cross(W ax,W ay,W bx,W by){return to_bits(from_bits(ax)*from_bits(by)-from_bits(ay)*from_bits(bx));}
}
