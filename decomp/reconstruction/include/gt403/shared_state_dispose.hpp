#pragma once
#include "gt403/scalar_state_dispose.hpp"
namespace gt403::SharedStateDisposeModel {
using namespace ScalarStateDisposeModel;
using Control=std::array<unsigned,32>;
inline U Destroy(Bytes& a,Control& c,U field,U owned,U point,U control){
 if((field!=0x40&&field!=0x68)||(owned!=0&&owned!=0x10)||Load(a,16+field)!=control)throw std::invalid_argument("state domain");
 Put(a,16,point);
 if(control){
   U count=0;for(U i=0;i<4;++i)count|=U(c[8+i])<<(8*i);
   if(count<2||count>0x7fffffff)throw std::invalid_argument("nonterminal count");
   --count;for(U i=0;i<4;++i)c[8+i]=unsigned((count>>(8*i))&255);
 }
 return owned?Load(a,16+owned):0;
}
}
