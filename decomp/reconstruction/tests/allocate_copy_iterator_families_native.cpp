#include "gt403/allocate_copy_iterator_families.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::AllocateCopyIteratorFamiliesModel;
bool read(std::istream& f,State& s,Bytes& src){for(auto p:{&s.globals,&s.counter,&s.node,&s.payload,&s.handle,&src})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const State& a,const State& b){return a.globals==b.globals&&a.counter==b.counter&&a.node==b.node&&a.payload==b.payload&&a.handle==b.handle;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-allocate-copy-iterator-families-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> kinds;U va,seed,kind,bias,size,wide,align,type,category,heap,success,active,reentrant,count,stride,vector,payload_len,full,used,dest,target,src_len;f>>std::hex;
 while(f>>va>>seed>>kind>>bias>>size>>wide>>align>>type>>category>>heap>>success>>active>>reentrant>>count>>stride>>vector>>payload_len>>full>>used>>dest>>target>>src_len){
  if(seed>=16||kind!=0||!stride||stride>4096||count>4||used>count||size!=count*stride||wide!=size||size>4096||payload_len!=std::max<U>(256,size+64)||align!=4||type!=0||category!=0x40c00000||full>1||vector!=1||success>1||active!=(full&&count!=0)||(!full&&success)||(!dest&&used)||src_len!=4*stride||reentrant>1||!seen.emplace(va,seed).second||kinds.emplace(va,full).first->second!=full)return 3;
  State s,want;s.payload.resize(payload_len);want.payload.resize(payload_len);s.handle.resize(16);want.handle.resize(16);Bytes source(src_len),ws(src_len);U result,n;
  if(!read(f,s,source)||!(f>>result)||!read(f,want,ws)||!(f>>n)||n>8)return 3;
  std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 3;
  auto got=full?AllocateAndCopy(s,source,bias,count,stride,heap,success,reentrant,used,target):CopyRange(s,source,stride,used,dest,target);
  if(got.value!=result||got.events!=events||!equal(s,want)||source!=ws){std::cerr<<"allocate copy mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 U roots=0;for(auto p:kinds)roots+=p.second;
 if(!f.eof()||roots!=48||kinds.size()!=96||seen.size()!=1536)return 3;
 std::cout<<"96 independent allocate-copy-iterator-families models, 1536 conditional native/compiled comparisons\n";
}
