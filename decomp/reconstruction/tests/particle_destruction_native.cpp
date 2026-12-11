#include "gt403/particle_destruction.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::ParticleDestructionModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-destruction-v1")return 2;
 std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
 while(f>>va>>seed>>kind){
  if((va!=0xfbb394&&va!=0xbaab64)||kind!=(va==0xbaab64)||seed>=32||!seen[va].insert(seed).second)return 3;
  Input x{};x.kind=kind;if(!(f>>x.vtable))return 3;
  for(auto& v:x.cookie)if(!(f>>v))return 3;
  for(auto& v:x.count)if(!(f>>v))return 3;
  for(auto& v:x.strong)if(!(f>>v))return 3;
  for(auto& e:x.elements){
   if(!(f>>e.address>>e.kind>>e.vptr))return 3;
   for(auto& v:e.owned)if(!(f>>v))return 3;
   for(auto& v:e.vec)if(!(f>>v))return 3;
   for(auto& v:e.length)if(!(f>>v))return 3;
   for(auto& v:e.ctrl)if(!(f>>v))return 3;
  }
  Result want{};for(auto& v:want.system)if(!(f>>v))return 3;
  for(auto& v:want.strong)if(!(f>>v))return 3;
  for(auto& e:want.elements){if(!(f>>e.vptr))return 3;for(auto& v:e.owned)if(!(f>>v))return 3;}
  if(!(f>>want.n)||want.n>want.freed.size())return 3;
  for(auto& v:want.freed)if(!(f>>v))return 3;
  auto got=Evaluate(x);
  bool ok=got.system==want.system&&got.strong==want.strong&&got.n==want.n&&got.freed==want.freed;
  for(unsigned i=0;i<4;++i)ok=ok&&got.elements[i].vptr==want.elements[i].vptr&&got.elements[i].owned==want.elements[i].owned;
  if(!ok){std::cerr<<"mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}++total;
 }
 if(!f.eof()||seen.size()!=2)return 3;
 for(const auto& p:seen)if(p.second.size()!=32)return 3;
 std::cout<<seen.size()<<" independent particle-destruction models, "<<total<<" conditional native/compiled comparisons\n";
}
