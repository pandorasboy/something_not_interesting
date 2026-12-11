#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ParticleDestructionModel {
using U=std::uint64_t;
using W=std::uint32_t;
struct Element { U address=0,kind=0,vptr=0; std::array<U,5> owned{};std::array<U,2> vec{},length{};std::array<U,6> ctrl{}; };
struct Input {U kind=0,vtable=0;std::array<U,3> cookie{},count{},strong{};std::array<Element,4> elements{};};
struct Result {std::array<U,3> system{},strong{};std::array<Element,4> elements{};std::array<U,35> freed{};U n=0;};
inline Result Evaluate(const Input& x){
 if(x.kind>1)throw std::invalid_argument("kind");
 Result r{};r.strong=x.strong;r.elements=x.elements;
 for(unsigned i=0;i<3;++i){if(x.count[i]>2||(!x.cookie[i]&&x.count[i]))throw std::invalid_argument("cookie");r.system[i]=x.cookie[i]?x.cookie[i]+8:0;}
 auto release=[&](U p){if(p){if(r.n>=r.freed.size())throw std::invalid_argument("free list");r.freed[r.n++]=p;}};
 auto destroy=[&](unsigned i){
   auto& e=r.elements.at(i);
   if(!e.address||e.kind>1)throw std::invalid_argument("element");
   if(!e.kind)e.vptr=x.vtable;
   for(auto& p:e.owned){release(p);p=0;}
   for(unsigned v=0;v<2;++v){
     if(e.length[v]>3||(!e.vec[v]&&e.length[v]))throw std::invalid_argument("vector");
     for(unsigned k=0;k<e.length[v];++k){U c=e.ctrl[v*3+k];if(c){if(c>3||r.strong[c-1]<=1)throw std::invalid_argument("terminal release");--r.strong[c-1];}}
     release(e.vec[v]);
   }
 };
 if(!x.kind){destroy(0);return r;}
 for(unsigned a=0;a<3;++a){
   if(!x.cookie[a])continue;
   if(a)for(U j=x.count[a];j>0;--j)destroy((a-1)*2+j-1);
   release(x.cookie[a]);r.system[a]=0;
 }
 return r;
}
}
