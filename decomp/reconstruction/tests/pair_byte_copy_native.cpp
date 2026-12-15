#include "gt403/allocator_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::AllocatorFamiliesModel;
static const std::set<U> vectors{0x15873cc,0x1665f80,0x15617c4},facades{0x157172c,0x1571aa8};
static U construct(U v,Bytes& dst,const Bytes& src,const Bytes& src2,Bytes& c0,Bytes& c1,U p0,U p1,U final,U a0,U a1,U a2,U base,U source,U source2){
 if(vectors.count(v)){
  const bool separate=v==0x15617c4;
  if(a0!=base||a1!=source||a2!=(separate?source2:0))throw std::invalid_argument("args");
  Put(dst,0,Get(src,0,4),4);
  const Bytes& s=separate?src2:src;const unsigned so=separate?0:8;
  if(Get(s,so)||Get(s,so+8)||Get(s,so+16))throw std::invalid_argument("vector");
  Put(dst,8,0);Put(dst,16,0);Put(dst,24,0);return 0;
 }
 if(facades.count(v)){
  if(a0!=base||a1!=source||a2!=source2||!final||Get(src2,0)!=final)throw std::invalid_argument("args");
  Put(dst,0,Get(src,0));Put(dst,8,final);
  for(unsigned k=0;k<2;++k){
   const U p=Get(src2,8+8*k);Bytes& c=k?c1:c0;
   if(p){if(p!=(k?p1:p0))throw std::invalid_argument("control");U n=Get(c,8,4);if(!n||n>=0x7fffffff)throw std::invalid_argument("count");Put(c,8,n+1,4);}
   Put(dst,16+8*k,p);
  }
  return 0;
 }
 if(v!=0x16684c4||a0!=a1||a2!=final)throw std::invalid_argument("empty byte copy");
 return a2;
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-pair-byte-copy-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U v,seed,base,source,source2,p0,p1,final,a0,a1,a2,ret;f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>base>>source>>source2>>p0>>p1>>final>>a0>>a1>>a2)||seed>=32||!seen.emplace(v,seed).second)return 3;
  roots.insert(v);Bytes dst(128),src(128),src2(128),c0(32),c1(32),want(128),ws(128),ws2(128),wc0(32),wc1(32);
  for(auto p:{&dst,&src,&src2,&c0,&c1})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  if(!(f>>ret))return 3;
  for(auto p:{&want,&ws,&ws2,&wc0,&wc1})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  if(construct(v,dst,src,src2,c0,c1,p0,p1,final,a0,a1,a2,base,source,source2)!=ret||dst!=want||src!=ws||src2!=ws2||c0!=wc0||c1!=wc1)return 1;
 }
 auto expected=vectors;expected.insert(facades.begin(),facades.end());expected.insert(0x16684c4);
 if(!f.eof()||roots!=expected||seen.size()!=192)return 3;
 std::cout<<"6 distinct roots, 192 native/compiled comparisons passed\n";
}
