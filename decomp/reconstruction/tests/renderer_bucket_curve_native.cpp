#include "gt403/renderer_bucket_curve.hpp"
#include <fstream>
#include <iostream>
#include <string>
using namespace gt403::RendererBucketCurveModel;
int main(int argc,char** argv){
 if(argc!=3)return 2;
 const U roots=std::stoull(argv[2]);if(roots!=4&&roots!=10)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-renderer-bucket-curve-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> addresses;U va,seed,kind,deleting,base,final,curve,n;
 f>>std::hex;
 while(f>>va>>seed>>kind>>deleting>>base>>final>>curve>>n){
  if(kind>2||deleting>1||seed>=32||!n||n>16||!seen.emplace(va,seed).second)return 3;
  addresses.insert(va);Regions a,want;
  for(auto p:{&a,&want})for(U j=0;j<n;++j){
   U at,len;if(!(f>>at>>len)||!len||len>0x280)return 3;
   Bytes b(len);for(auto& x:b)if(!(f>>x)||x>255)return 3;
   if(!p->emplace(at,std::move(b)).second)return 3;
  }
  U count;if(!(f>>count)||count>16)return 3;
  std::vector<Event> events(count);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 3;
  if(Destroy(a,kind,deleting,base,final,curve)!=events||a!=want){std::cerr<<"renderer bucket/curve mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||addresses.size()!=roots||seen.size()!=32*roots)return 3;
 std::cout<<"models="<<roots<<" comparisons="<<32*roots<<"\n";
}
