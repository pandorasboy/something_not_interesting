#include "gt403/allocation_extension_families.hpp"
#include <fstream>
#include <algorithm>
#include <iostream>
#include <set>
#include <map>
#include <string>
using namespace gt403::AllocationExtensionFamiliesModel;
bool read(std::istream& f,State& s){for(auto p:{&s.globals,&s.counter,&s.node,&s.payload,&s.handle})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const State& a,const State& b){return a.globals==b.globals&&a.counter==b.counter&&a.node==b.node&&a.payload==b.payload&&a.handle==b.handle;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-allocation-extension-families-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> kinds;std::map<U,U> strides;U va,seed,kind,bias,size,wide,align,type,category,heap,success,active,reentrant,count,stride,vector,payload_len;f>>std::hex;
 while(f>>va>>seed>>kind>>bias>>size>>wide>>align>>type>>category>>heap>>success>>active>>reentrant>>count>>stride>>vector>>payload_len){
  if(seed>=16||kind!=0||vector>1||(!stride||stride>4096)||payload_len!=std::max<U>(256,size+64)||size!=(count*stride&0xffffffff)||wide!=count*stride||align!=4||type!=0||category!=0x40c00000||active!=(size!=0)||success>1||active>1||reentrant>1||!seen.emplace(va,seed).second)return 3;
  auto p=kinds.emplace(va,vector);if(p.first->second!=vector||strides.emplace(va,stride).first->second!=stride)return 3;
  State s,want;s.payload.resize(payload_len);want.payload.resize(payload_len);U result,n;
  if(!read(f,s)||!(f>>result)||!read(f,want)||!(f>>n)||n>4)return 3;
  std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 3;
  auto got=vector?VectorAllocate(s,bias,count,stride,heap,success,reentrant):ContainerAllocate(s,bias,count,stride,heap,success,reentrant);
  if(got.value!=result||got.events!=events||!equal(s,want)){std::cerr<<"allocator mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 std::array<U,5> counts{};for(auto p:kinds)++counts[p.second];
 if(!f.eof()||kinds.empty()||seen.size()!=kinds.size()*16)return 3;
 std::cout<<kinds.size()<<" independent allocation-extension-families models, "<<seen.size()<<" conditional native/compiled comparisons\n";
}
