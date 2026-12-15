#include "gt403/allocator_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <array>
using namespace gt403::AllocatorFamiliesModel;
static const std::set<U> copies{0x166810c,0x167cda4,0x1572808};
static const std::set<U> arguments{0x156cc34,0x15b2e5c};
static void construct(U va,Bytes& dst,const Bytes& src,const Bytes& src2,std::array<Bytes,3>& controls){
 const bool arg=arguments.count(va)!=0;
 const bool ws=va==0x166810c||va==0x156cc34;
 const bool community=va==0x167cda4||va==0x15b2e5c;
 if(!arg&&!copies.count(va))throw std::invalid_argument("root");
 auto retain=[&](unsigned d,const Bytes& s,unsigned off){
  const U p=Get(s,off);
  if(p){
   unsigned k;
   if(p==0xa00100)k=0;else if(p==0xb00100)k=1;else if(p==0xd00100)k=2;else throw std::invalid_argument("control");
   U n=Get(controls[k],8,4);
   if(!n||n>=0x7fffffff)throw std::invalid_argument("count");
   Put(controls[k],8,n+1,4);
  }
  Put(dst,d,p);
 };
 retain(0,src,0);
 const Bytes& second=arg?src2:src;
 const unsigned start=arg?0:8;
 if(ws)retain(8,second,start);
 else {
  retain(16,second,start+8);
  if(community)for(unsigned off:{16u,28u,40u}){
   Put(dst,8+off,Get(second,start+off),8);
   Put(dst,16+off,Get(second,start+off+8,2),2);
   Put(dst,18+off,Get(second,start+off+10,1),1);
  }
 }
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-typed-pair-copy-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed;f>>std::hex;
 while(f>>va>>seed){
  if(seed>=32||!seen.emplace(va,seed).second)return 3;
  roots.insert(va);Bytes dst(64),src(64),src2(64),want(64),ws(64),ws2(64);
  std::array<Bytes,3> c{Bytes(32),Bytes(32),Bytes(32)},wc{Bytes(32),Bytes(32),Bytes(32)};
  for(auto p:{&dst,&src,&src2,&c[0],&c[1],&c[2],&want,&ws,&ws2,&wc[0],&wc[1],&wc[2]})
   for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  construct(va,dst,src,src2,c);
  if(dst!=want||src!=ws||src2!=ws2||c!=wc){std::cerr<<"constructor mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 auto expected=copies;expected.insert(arguments.begin(),arguments.end());
 if(!f.eof()||roots!=expected||seen.size()!=160)return 3;
 std::cout<<"5 distinct roots, 160 native/compiled comparisons passed\n";
}
