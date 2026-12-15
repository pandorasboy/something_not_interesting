#include "gt403/allocator_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::AllocatorFamiliesModel;
static void copy(U va,Bytes& dst,const Bytes& src,Bytes& a,Bytes& b,U source,U point){
 if(Get(src,0)!=source||!source||!point)throw std::invalid_argument("source");
 const bool batch=va==0x15113fc;
 if(!batch){
  if(va!=0x149dbd4&&va!=0x14a5c4c&&va!=0x14a8278&&va!=0x14a8c0c)throw std::invalid_argument("root");
  if(Get(src,56)||Get(src,64)||Get(src,72))throw std::invalid_argument("nonempty vector");
  Put(dst,8,0,4);
  for(unsigned i=16;i<32;++i)dst[i]=src[i];
  dst[40]=src[40];for(unsigned i=44;i<48;++i)dst[i]=src[i];
  for(unsigned i=56;i<80;++i)dst[i]=0;
 }
 Put(dst,0,point);
 const U x=Get(src,batch?8:32),y=Get(src,batch?16:48);
 if((x&&x!=0xa00100)||(y&&y!=0xb00100))throw std::invalid_argument("controls");
 Put(dst,batch?8:32,x);Put(dst,batch?16:48,y);
 for(auto c:{std::pair<U,Bytes*>(x,&a),std::pair<U,Bytes*>(y,&b)})if(c.first){
  U n=Get(*c.second,8,4);if(!n||n>=0x7fffffff)throw std::invalid_argument("count");Put(*c.second,8,n+1,4);
 }
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-forwarding-copy-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,source,point;f>>std::hex;
 while(f>>va>>seed>>source>>point){
  if(seed>=32||!seen.emplace(va,seed).second)return 3;
  roots.insert(va);Bytes dst(128),src(128),a(32),b(32),want(128),ws(128),wa(32),wb(32);
  for(auto p:{&dst,&src,&a,&b,&want,&ws,&wa,&wb})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  copy(va,dst,src,a,b,source,point);
  if(dst!=want||src!=ws||a!=wa||b!=wb){std::cerr<<"constructor mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots!=std::set<U>{0x15113fc,0x149dbd4,0x14a5c4c,0x14a8278,0x14a8c0c}||seen.size()!=160)return 3;
 std::cout<<"5 distinct roots, 160 native/compiled comparisons passed\n";
}
