#include "gt403/allocator_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::AllocatorFamiliesModel;
static const std::set<U> trees{0x155c17c,0x1662620,0x167b508};
static const std::set<U> vectors{0x155b758,0x1661ff4,0x1675618,0x1678238};
static void construct(U va,Bytes& dst,const Bytes& src,Bytes& ctrl,U base,U source,U control){
 const U p=Get(src,8);
 if(p){
  if(p!=control)throw std::invalid_argument("control");
  const U n=Get(ctrl,8,4);if(!n||n>=0x7fffffff)throw std::invalid_argument("count");
  Put(ctrl,8,n+1,4);
 }
 Put(dst,8,p);
 if(trees.count(va)){
  const unsigned o=va==0x167b508?16:24;
  if(Get(src,o+8,4)||Get(src,o+16)||Get(src,o+24)!=source+o+8||Get(src,o+32)!=source+o+8||Get(src,o+40))throw std::invalid_argument("not an empty tree");
  Put(dst,o+8,0,4);Put(dst,o+16,0);Put(dst,o+24,base+o+8);Put(dst,o+32,base+o+8);Put(dst,o+40,0);
 }else{
  if(!vectors.count(va))throw std::invalid_argument("root");
  if(Get(src,16)||Get(src,24)||Get(src,32))throw std::invalid_argument("not null-storage vector");
  Put(dst,16,0);Put(dst,24,0);Put(dst,32,0);
 }
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-id-container-copy-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,base,source,source2,control;f>>std::hex;
 while(f>>va>>seed>>base>>source>>source2>>control){
  if(seed>=32||!seen.emplace(va,seed).second||base==source||base==source2||source==source2||!control)return 3;
  roots.insert(va);Bytes dst(128),src(128),src2(128),ctrl(32),want(128),ws(128),ws2(128),wc(32);
  for(auto p:{&dst,&src,&src2,&ctrl,&want,&ws,&ws2,&wc})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  construct(va,dst,src,ctrl,base,source,control);
  if(dst!=want||src!=ws||src2!=ws2||ctrl!=wc){std::cerr<<"constructor mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 auto expected=trees;expected.insert(vectors.begin(),vectors.end());
 if(!f.eof()||roots!=expected||seen.size()!=224)return 3;
 std::cout<<"7 distinct roots, 224 native/compiled comparisons passed\n";
}
