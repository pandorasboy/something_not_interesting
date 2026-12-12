#include "gt403/refcounted_vector_destructors.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RefcountedVectorDestructorsModel;
bool read(std::istream& f,State& s){for(auto p:{&s.globals,&s.counter,&s.node,&s.payload,&s.handle})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const State& a,const State& b){return a.globals==b.globals&&a.counter==b.counter&&a.node==b.node&&a.payload==b.payload&&a.handle==b.handle;}
int main(int argc,char** argv){
 if(argc!=3)return 2;
 U roots=std::stoull(argv[2]);if(!roots||roots>31)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-refcounted-vector-destructors-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> strides;U va,seed,kind,bias,size,wide,align,type,category,heap,success,active,reentrant,stride,capacity,used,payload_len,full,target,initial,final;f>>std::hex;
 while(f>>va>>seed>>kind>>bias>>size>>wide>>align>>type>>category>>heap>>success>>active>>reentrant>>stride>>capacity>>used>>payload_len>>full>>target>>initial>>final){
  if(seed>=16||kind!=1||!stride||stride>4096||capacity>4||used>capacity||size!=capacity*stride||wide!=size||size>4096||payload_len!=std::max<U>(256,size+64)||align!=4||type!=0||category!=0x40c00000||success||full!=1||active!=(full&&capacity!=0)||!target||reentrant>1||!seen.emplace(va,seed).second||strides.emplace(va,stride).first->second!=stride)return 3;
  State s,want;s.payload.resize(payload_len);want.payload.resize(payload_len);s.handle.resize(24);want.handle.resize(24);U result,n;
  Bytes prefix(16),wp(16);
  if(!read(f,s))return 3;
  for(auto& x:prefix)if(!(f>>x)||x>255)return 3;
  if(!(f>>result)||!read(f,want))return 3;
  for(auto& x:wp)if(!(f>>x)||x>255)return 3;
  if(!(f>>n)||n>7)return 3;
  if(Get(s.handle,8)-Get(s.handle,0)!=used*stride||Get(s.handle,16)-Get(s.handle,0)!=size)return 3;
  std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 3;
  auto got=Destroy(s,prefix,bias,stride,heap,reentrant,target,initial,final);
  if(got.value!=result||got.events!=events||!equal(s,want)||prefix!=wp){std::cerr<<"base destruction mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||strides.size()!=roots||seen.size()!=16*roots)return 3;
 std::cout<<roots<<" independent refcounted-vector-destructors models, "<<16*roots<<" conditional native/compiled comparisons\n";
}
