#include "gt403/allocator_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <map>
#include <string>
using namespace gt403::AllocatorFamiliesModel;
bool read(std::istream& f,State& s){for(auto p:{&s.globals,&s.counter,&s.node,&s.payload,&s.handle})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const State& a,const State& b){return a.globals==b.globals&&a.counter==b.counter&&a.node==b.node&&a.payload==b.payload&&a.handle==b.handle;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-typed-free-reference-families-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> kinds;U va,seed,kind,bias,size,wide,align,type,category,heap,success,active,reentrant;f>>std::hex;
 while(f>>va>>seed>>kind>>bias>>size>>wide>>align>>type>>category>>heap>>success>>active>>reentrant){
  if(seed>=16||kind!=4||success>1||active>1||reentrant>1||!seen.emplace(va,seed).second)return 3;
  auto p=kinds.emplace(va,kind);if(p.first->second!=kind)return 3;
  State s,want;U result,n;
  if(!read(f,s)||!(f>>result)||!read(f,want)||!(f>>n)||n>4)return 3;
  std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 3;
  auto got=Execute(s,kind,bias,size,wide,align,type,category,heap,success,active,reentrant);
  if(got.value!=result||got.events!=events||!equal(s,want)){std::cerr<<"allocator mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 std::array<U,5> counts{};for(auto p:kinds)++counts[p.second];
 if(!f.eof()||counts!=std::array<U,5>{0,0,0,0,36}||seen.size()!=576)return 3;
 std::cout<<"36 independent typed-free-reference-families models, 576 conditional native/compiled comparisons\n";
}
