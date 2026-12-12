#include "gt403/vector_deallocation_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <map>
#include <string>
using namespace gt403::VectorDeallocationFamiliesModel;
bool read(std::istream& f,State& s){for(auto p:{&s.globals,&s.counter,&s.node,&s.payload,&s.handle})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const State& a,const State& b){return a.globals==b.globals&&a.counter==b.counter&&a.node==b.node&&a.payload==b.payload&&a.handle==b.handle;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-vector-deallocation-families-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> kinds;U va,seed,kind,bias,size,wide,align,type,category,heap,success,active,reentrant;f>>std::hex;
 while(f>>va>>seed>>kind>>bias>>size>>wide>>align>>type>>category>>heap>>success>>active>>reentrant){
  if(seed>=16||kind!=1||success>1||active>1||reentrant>1||!seen.emplace(va,seed).second)return 3;
  auto p=kinds.emplace(va,kind);if(p.first->second!=kind)return 3;
  State s,want;U result,n;
  if(!read(f,s)||!(f>>result)||!read(f,want)||!(f>>n)||n>4)return 3;
  std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 3;
  auto got=Deallocate(s,bias,size,wide,align,type,category,heap,success,active,reentrant);
  if(got.value!=result||got.events!=events||!equal(s,want)){std::cerr<<"allocator mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 std::array<U,5> counts{};for(auto p:kinds)++counts[p.second];
 if(!f.eof()||counts!=std::array<U,5>{0,113,0,0,0}||seen.size()!=1808)return 3;
 std::cout<<"113 independent vector-deallocation-families models, 1808 conditional native/compiled comparisons\n";
}
