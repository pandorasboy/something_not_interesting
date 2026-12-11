#pragma once
#include "gt403/particle_v2_state.hpp"
namespace gt403::ParticleConstructorModel {
using namespace ParticleV2StateModel;
using Array=std::array<unsigned,128>;
inline void Construct(Bytes& a,Array& b,U fresh,U vptr,U constant){
 if(!fresh||fresh%16)throw std::invalid_argument("fresh storage");
 Zero(a,8,4);Zero(a,0x58,16);Put(a,0,vptr,8);
 for(unsigned off:{0x138u,0x154u,0x1a8u,0x1b4u,0x1c0u,0x1dcu,0x11cu,0x180u,0x248u})Zero(a,off,8);
 for(unsigned off:{0x6cu,0xd8u,0x124u,0x188u,0x254u})Zero(a,off,16);
 Zero(a,0x240,4);Zero(a,0x1f8,65);
 Put(a,0x268,0x3f800000,4);Put(a,0x26c,0x3f8000003f800000ULL,8);Zero(a,0x27c,4);
 b.fill(0);Put(a,0xc0,fresh,8);
 Strong c{};Reset(a,c,{},{},constant);
}
}
