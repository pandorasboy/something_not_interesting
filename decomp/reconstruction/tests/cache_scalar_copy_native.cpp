#include "gt403/allocator_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <array>
using namespace gt403::AllocatorFamiliesModel;
static const std::set<U> vectors{0x1574b80,0x15755a8,0x1575fd0},facades{0x1669594,0x1669710},caches{0x15cbf24,0x15cd468,0x15cd9e4,0x15cdfd4,0x15ce938,0x15cf5e0,0x15cffdc,0x15d1244,0x15dd5f0,0x15ebb08,0x15fe528};
static void construct(U v,Bytes& dst,const Bytes& src,std::array<Bytes,3>& c,const std::array<U,3>& p,U final){
 if(vectors.count(v)){
  if(final||Get(src,8)||Get(src,16)||Get(src,24))throw std::invalid_argument("vector");
  Put(dst,0,Get(src,0));Put(dst,8,0);Put(dst,16,0);Put(dst,24,0);return;
 }
 const bool cache=caches.count(v);if(!cache&&!facades.count(v))throw std::invalid_argument("root");
 const unsigned off=cache?16:8;
 if(!final||Get(src,off)!=final)throw std::invalid_argument("vptr");
 Put(dst,off,final);
 if(cache){Put(dst,40,Get(src,40));Put(dst,48,Get(src,48));}else Put(dst,0,Get(src,0));
 const std::array<unsigned,3> fields=cache?std::array<unsigned,3>{8,24,32}:std::array<unsigned,3>{16,24,0};
 for(unsigned k=0;k<(cache?3U:2U);++k){
  const U q=Get(src,fields[k]);if(q){
   if(q!=p[k])throw std::invalid_argument("control");
   U n=Get(c[k],8,4);if(!n||n>=0x7fffffff)throw std::invalid_argument("count");Put(c[k],8,n+1,4);
  }
  Put(dst,fields[k],q);
 }
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-cache-scalar-copy-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U v,seed,base,source,final;std::array<U,3> p{};f>>std::hex;
 while(f>>v){
  if(!(f>>seed>>base>>source>>p[0]>>p[1]>>p[2]>>final)||seed>=32||!seen.emplace(v,seed).second||base==source||p[0]!=0xa00100||p[1]!=0xb00100||p[2]!=0xc00100)return 3;
  roots.insert(v);Bytes dst(128),src(128),want(128),ws(128);std::array<Bytes,3> c{Bytes(32),Bytes(32),Bytes(32)},wc=c;
  for(auto q:{&dst,&src,&c[0],&c[1],&c[2],&want,&ws,&wc[0],&wc[1],&wc[2]})for(auto& x:*q)if(!(f>>x)||x>255)return 3;
  construct(v,dst,src,c,p,final);
  if(dst!=want||src!=ws||c!=wc)return 1;
 }
 auto expected=vectors;expected.insert(facades.begin(),facades.end());expected.insert(caches.begin(),caches.end());
 if(!f.eof()||roots!=expected||seen.size()!=512)return 3;
 std::cout<<"16 distinct roots, 512 native/compiled comparisons passed\n";
}
