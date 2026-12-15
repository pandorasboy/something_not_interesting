#include "gt403/allocator_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <array>
using namespace gt403::AllocatorFamiliesModel;
static const std::set<U> roots_expected{0x1556c0c,0x165f828,0x1556bb4,0x1675a5c,0x159c6f0};
static void construct(U va,Bytes& dst,const Bytes& src,const Bytes& src2,std::array<Bytes,3>& controls,U point){
 if(!roots_expected.count(va)||!point)throw std::invalid_argument("root/vptr");
 const bool arg=va==0x1556bb4||va==0x159c6f0;
 const Bytes& second=arg?src2:src;
 const unsigned start=arg?0:16;
 if(Get(second,start)!=point)throw std::invalid_argument("source vptr");
 Put(dst,16,point);
 const std::array<U,3> ptrs{Get(src,8),Get(second,start+8),Get(second,start+16)};
 const std::array<U,3> addresses{0xa00100,0xb00100,0xd00100};
 const std::array<unsigned,3> offsets{8,24,32};
 for(unsigned k=0;k<3;++k){
  const U p=ptrs[k];if(p){
   if(p!=addresses[k])throw std::invalid_argument("typed control");
   const U n=Get(controls[k],8,4);if(!n||n>=0x7fffffff)throw std::invalid_argument("count");
   Put(controls[k],8,n+1,4);
  }
  Put(dst,offsets[k],p);
 }
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-id-result-pair-copy-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,point;f>>std::hex;
 while(f>>va>>seed>>point){
  if(seed>=32||!seen.emplace(va,seed).second)return 3;
  roots.insert(va);Bytes dst(64),src(64),src2(64),want(64),ws(64),ws2(64);
  std::array<Bytes,3> c{Bytes(32),Bytes(32),Bytes(32)},wc{Bytes(32),Bytes(32),Bytes(32)};
  for(auto p:{&dst,&src,&src2,&c[0],&c[1],&c[2],&want,&ws,&ws2,&wc[0],&wc[1],&wc[2]})
   for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  construct(va,dst,src,src2,c,point);
  if(dst!=want||src!=ws||src2!=ws2||c!=wc){std::cerr<<"constructor mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots!=roots_expected||seen.size()!=160)return 3;
 std::cout<<"5 distinct roots, 160 native/compiled comparisons passed\n";
}
