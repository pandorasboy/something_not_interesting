#pragma once
#include "gt403/scalar_state_dispose.hpp"
namespace gt403::InlineSharedDisposeModel {
using namespace ScalarStateDisposeModel;
using Control=std::array<unsigned,32>;
using Vector=std::array<unsigned,48>;
template<class A> inline U Read(const A& a,U o,U width){U v=0;for(U i=0;i<width;++i)v|=U(a.at(o+i))<<(8*i);return v;}
inline U Dispose(Bytes& a,const Vector& v,std::array<Control,2>& c,const std::array<U,2>& ptr,U kind,U point,U vec,U n){
 if(kind>1||n>3||(!kind&&(vec||n)))throw std::invalid_argument("domain");
 Put(a,16,point);
 auto release=[&](U p){if(!p)return;unsigned j=p==ptr[0]?0:p==ptr[1]?1:2;if(j==2)throw std::invalid_argument("control");auto count=Read(c[j],8,4);if(count<2||count>0x7fffffff)throw std::invalid_argument("nonterminal");--count;for(U i=0;i<4;++i)c[j][8+i]=unsigned((count>>(8*i))&255);};
 if(!kind){release(Load(a,32));return 0;}
 if(Load(a,24)!=vec||Load(a,32)!=vec+16*n||(!vec&&n))throw std::invalid_argument("vector");
 for(U i=0;i<n;++i)release(Read(v,i*16+8,8));
 return vec;
}
}
