#include "gt403/allocator_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::AllocatorFamiliesModel;
static void retain(Bytes& dst,const Bytes& src,Bytes& ctrl,U control,unsigned off){
 const U p=Get(src,off);
 if(p){
  if(p!=control)throw std::invalid_argument("control");
  const U n=Get(ctrl,8,4);if(!n||n>=0x7fffffff)throw std::invalid_argument("count");
  Put(ctrl,8,n+1,4);
 }
 Put(dst,off,p);
}
static void construct(U va,Bytes& dst,const Bytes& src,Bytes& ctrl,U control){
 unsigned off=24;
 if(va==0x15967bc){retain(dst,src,ctrl,control,16);}
 else if(va==0x1673c44){retain(dst,src,ctrl,control,8);retain(dst,src,ctrl,control,32);off=40;}
 else throw std::invalid_argument("root");
 if(Get(src,off)||Get(src,off+8)||Get(src,off+16))throw std::invalid_argument("not null-storage vector");
 Put(dst,off,0);Put(dst,off+8,0);Put(dst,off+16,0);
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-user-info-copy-v1")return 2;
 const std::set<U> expected{0x15967bc,0x1673c44};
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,base,source,source2,control;f>>std::hex;
 while(f>>va>>seed>>base>>source>>source2>>control){
  if(seed>=32||!expected.count(va)||!seen.emplace(va,seed).second||base==source||base==source2||source==source2||!control)return 3;
  roots.insert(va);Bytes dst(128),src(128),src2(128),ctrl(32),want(128),ws(128),ws2(128),wc(32);
  for(auto p:{&dst,&src,&src2,&ctrl,&want,&ws,&ws2,&wc})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  construct(va,dst,src,ctrl,control);
  if(dst!=want||src!=ws||src2!=ws2||ctrl!=wc){std::cerr<<"constructor mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots!=expected||seen.size()!=64)return 3;
 std::cout<<"2 distinct roots, 64 native/compiled comparisons passed\n";
}
