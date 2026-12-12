#include "gt403/root_delete_chains.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <map>
#include <string>
using namespace gt403::RootDeleteChainsModel;
bool read(std::istream& f,State& s){for(auto p:{&s.globals,&s.counter,&s.node,&s.payload,&s.handle})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const State& a,const State& b){return a.globals==b.globals&&a.counter==b.counter&&a.node==b.node&&a.payload==b.payload&&a.handle==b.handle;}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-root-delete-chains-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> counts;U va,seed,kind,bias,size,wide,align,type,category,heap,success,active,reentrant;f>>std::hex;
 while(f>>va>>seed>>kind>>bias>>size>>wide>>align>>type>>category>>heap>>success>>active>>reentrant){
  if((va!=0x1436b50&&va!=0x1512b78)||seed>=16||kind!=3||success||active>1||reentrant>1||!seen.emplace(va,seed).second)return 3;
  ++counts[va];State s,want;U result,n,destructors,deletes;
  if(!read(f,s)||!(f>>result)||!read(f,want)||!(f>>n)||n>3)return 3;
  std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 3;
  if(!(f>>destructors>>deletes))return 3;
  const auto got=Delete(s,va==0x1512b78,bias,size,wide,align,type,category,heap,success,active,reentrant);
  if(got.allocator.value!=result||got.allocator.events!=events||!equal(s,want)||got.destructors!=destructors||got.deletes!=deletes){std::cerr<<"root delete mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||counts.size()!=2||seen.size()!=32||counts[0x1436b50]!=16||counts[0x1512b78]!=16)return 3;
 std::cout<<"models=2 comparisons=32\n";
}
