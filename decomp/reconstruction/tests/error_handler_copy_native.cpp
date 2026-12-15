#include "gt403/allocator_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::AllocatorFamiliesModel;
static U copy(U va,Bytes& dst,const Bytes& src,U base,U source,U sourcepoint,U point,U first,U last,U result,U alloc){
 if(va==0x1591720){
  if(first!=last||!alloc)throw std::invalid_argument("not empty");
  return result;
 }
 const bool tree=va==0x1571220;
 if(!tree){
  if(va!=0x14633ac&&va!=0x146333c)throw std::invalid_argument("root");
  if(Get(src,0)!=sourcepoint||!point)throw std::invalid_argument("source");
  Put(dst,0,point);for(unsigned i=8;i<21;++i)dst[i]=src[i];
 }
 unsigned off=tree?0:24;
 if(Get(src,off+8,4)||Get(src,off+16)||Get(src,off+24)!=source+off+8||Get(src,off+32)!=source+off+8||Get(src,off+40))throw std::invalid_argument("invalid empty tree");
 Put(dst,off+8,0,4);Put(dst,off+16,0);Put(dst,off+24,base+off+8);Put(dst,off+32,base+off+8);Put(dst,off+40,0);
 return 0;
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-error-handler-copy-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,base,source,sourcepoint,point,first,last,result,alloc,ret;f>>std::hex;
 while(f>>va>>seed>>base>>source>>sourcepoint>>point>>first>>last>>result>>alloc){
  if(seed>=32||!seen.emplace(va,seed).second)return 3;
  roots.insert(va);Bytes dst(128),src(128),want(128),ws(128);
  for(auto p:{&dst,&src})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  if(!(f>>ret))return 3;
  for(auto p:{&want,&ws})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  if(copy(va,dst,src,base,source,sourcepoint,point,first,last,result,alloc)!=ret||dst!=want||src!=ws){std::cerr<<"constructor mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots!=std::set<U>{0x14633ac,0x146333c,0x1571220,0x1591720}||seen.size()!=128)return 3;
 std::cout<<"4 distinct roots, 128 native/compiled comparisons passed\n";
}
