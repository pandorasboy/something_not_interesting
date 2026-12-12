#include "gt403/allocation_growth_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <map>
#include <string>
using namespace gt403::AllocationGrowthFamiliesModel;
bool read(std::istream& f,State& s){for(auto p:{&s.globals,&s.counter,&s.node,&s.payload,&s.handle})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const State& a,const State& b){return a.globals==b.globals&&a.counter==b.counter&&a.node==b.node&&a.payload==b.payload&&a.handle==b.handle;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-allocation-growth-families-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> kinds;std::map<U,U> strides;U va,seed,kind,bias,size,wide,align,type,category,heap,success,active,reentrant,count,stride,vector;f>>std::hex;
 while(f>>va>>seed>>kind>>bias>>size>>wide>>align>>type>>category>>heap>>success>>active>>reentrant>>count>>stride>>vector){
  if(seed>=16||kind!=0||vector>1||(stride!=8&&stride!=16&&stride!=48)||size!=(count*stride&0xffffffff)||wide!=count*stride||align!=4||type!=0||category!=0x40c00000||active!=(size!=0)||success>1||active>1||reentrant>1||!seen.emplace(va,seed).second)return 3;
  auto p=kinds.emplace(va,vector);if(p.first->second!=vector||strides.emplace(va,stride).first->second!=stride)return 3;
  State s,want;U result,n;
  if(!read(f,s)||!(f>>result)||!read(f,want)||!(f>>n)||n>4)return 3;
  std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 3;
  auto got=vector?VectorAllocate(s,bias,count,stride,heap,success,reentrant):ContainerAllocate(s,bias,count,stride,heap,success,reentrant);
  if(got.value!=result||got.events!=events||!equal(s,want)){std::cerr<<"allocator mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 std::array<U,5> counts{};for(auto p:kinds)++counts[p.second];
 if(!f.eof()||counts!=std::array<U,5>{82,40,0,0,0}||seen.size()!=1952)return 3;
 std::cout<<"122 independent allocation-growth-families models, 1952 conditional native/compiled comparisons\n";
}
