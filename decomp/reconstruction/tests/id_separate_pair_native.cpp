#include "gt403/allocator_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::AllocatorFamiliesModel;
static const std::set<U> trees{0x155c124,0x15b1878,0x15acd54};
static const std::set<U> vectors{0x155b700,0x159bc04,0x15a1240,0x1596828};
static void retain(Bytes& dst,const Bytes& src,Bytes& ctrl,U control,unsigned so,unsigned dest){
 const U p=Get(src,so);
 if(p){
  if(p!=control)throw std::invalid_argument("control");
  const U n=Get(ctrl,8,4);if(!n||n>=0x7fffffff)throw std::invalid_argument("count");
  Put(ctrl,8,n+1,4);
 }
 Put(dst,dest,p);
}
static void construct(U va,Bytes& dst,const Bytes& src,const Bytes& src2,Bytes& ctrl,U base,U source2,U control){
 retain(dst,src,ctrl,control,8,8);
 if(va==0x1596828)retain(dst,src2,ctrl,control,16,32);
 if(trees.count(va)){
  const unsigned so=va==0x15acd54?0:8, dest=so+16;
  if(Get(src2,so+8,4)||Get(src2,so+16)||Get(src2,so+24)!=source2+so+8||Get(src2,so+32)!=source2+so+8||Get(src2,so+40))throw std::invalid_argument("not an empty tree");
  Put(dst,dest+8,0,4);Put(dst,dest+16,0);Put(dst,dest+24,base+dest+8);Put(dst,dest+32,base+dest+8);Put(dst,dest+40,0);
 }else{
  if(!vectors.count(va))throw std::invalid_argument("root");
  const unsigned so=va==0x1596828?24:0,dest=so+16;
  if(Get(src2,so)||Get(src2,so+8)||Get(src2,so+16))throw std::invalid_argument("not null-storage vector");
  Put(dst,dest,0);Put(dst,dest+8,0);Put(dst,dest+16,0);
 }
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-id-separate-pair-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,base,source,source2,control;f>>std::hex;
 while(f>>va){
  if(!(f>>seed>>base>>source>>source2>>control)||seed>=32||!seen.emplace(va,seed).second||base==source||base==source2||source==source2||!control)return 3;
  roots.insert(va);Bytes dst(128),src(128),src2(128),ctrl(32),want(128),ws(128),ws2(128),wc(32);
  for(auto p:{&dst,&src,&src2,&ctrl,&want,&ws,&ws2,&wc})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  construct(va,dst,src,src2,ctrl,base,source2,control);
  if(dst!=want||src!=ws||src2!=ws2||ctrl!=wc){std::cerr<<"constructor mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 auto expected=trees;expected.insert(vectors.begin(),vectors.end());
 if(!f.eof()||roots!=expected||seen.size()!=224)return 3;
 std::cout<<"7 distinct roots, 224 native/compiled comparisons passed\n";
}
