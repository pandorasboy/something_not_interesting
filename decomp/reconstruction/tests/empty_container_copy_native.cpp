#include "gt403/allocator_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::AllocatorFamiliesModel;
static const std::set<U> trees{0x1560c58,0x1562774,0x1571b50,0x1577270,0x1590ce8,0x1591344,0x15968c4,0x15a1934,0x15a23d8,0x1604c84,0x1628224,0x1633118,0x163615c};
static const std::set<U> vectors{0x14ebff4,0x159fba8,0x14d82e4};
static void construct(U va,Bytes& dst,const Bytes& src,const Bytes& src2,Bytes& ctrl,U base,U source,U control){
 if(trees.count(va)){
  if(Get(src,8,4)||Get(src,16)||Get(src,24)!=source+8||Get(src,32)!=source+8||Get(src,40))throw std::invalid_argument("not an empty tree");
  Put(dst,8,0,4);Put(dst,16,0);Put(dst,24,base+8);Put(dst,32,base+8);Put(dst,40,0);
 }else{
  if(!vectors.count(va))throw std::invalid_argument("root");
  const Bytes& vector=va==0x14d82e4?src2:src;
  const unsigned off=va==0x14d82e4?0:8;
  if(Get(vector,off)||Get(vector,off+8)||Get(vector,off+16))throw std::invalid_argument("not null-storage vector");
  const U p=Get(src,0);
  if(p){
   if(p!=control)throw std::invalid_argument("control");
   const U n=Get(ctrl,8,4);if(!n||n>=0x7fffffff)throw std::invalid_argument("count");
   Put(ctrl,8,n+1,4);
  }
  Put(dst,0,p);Put(dst,8,0);Put(dst,16,0);Put(dst,24,0);
 }
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-empty-container-copy-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,base,source,source2,control;f>>std::hex;
 while(f>>va>>seed>>base>>source>>source2>>control){
  if(seed>=32||!seen.emplace(va,seed).second||base==source||base==source2||source==source2||!control)return 3;
  roots.insert(va);Bytes dst(128),src(128),src2(128),ctrl(32),want(128),ws(128),ws2(128),wc(32);
  for(auto p:{&dst,&src,&src2,&ctrl,&want,&ws,&ws2,&wc})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  construct(va,dst,src,src2,ctrl,base,source,control);
  if(dst!=want||src!=ws||src2!=ws2||ctrl!=wc){std::cerr<<"constructor mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 auto expected=trees;expected.insert(vectors.begin(),vectors.end());
 if(!f.eof()||roots!=expected||seen.size()!=512)return 3;
 std::cout<<"16 distinct roots, 512 native/compiled comparisons passed\n";
}
