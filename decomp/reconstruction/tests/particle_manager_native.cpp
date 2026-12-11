#include "gt403/particle_manager.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::ParticleManagerModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-manager-v1")return 2;
 std::map<U,std::set<U>> seen;U root,seed;unsigned total=0;f>>std::hex;
 while(f>>root>>seed){
  Input x{};Result want{};
  if(!(f>>x.kind>>x.op>>x.typeinfo>>x.dst>>x.src>>x.fresh>>x.size)||x.kind>2||seed>=32||!seen[root].insert(seed).second)return 3;
  if(root!=std::array<U,3>{0xfbac88,0xfbad9c,0xfbaeb8}[x.kind])return 3;
  for(auto& v:x.source)if(!(f>>v))return 3;
  for(auto& v:x.initial)if(!(f>>v))return 3;
  if(!(f>>want.dst>>want.allocated>>want.freed))return 3;
  for(auto& v:want.copy)if(!(f>>v))return 3;
  auto got=Evaluate(x);
  if(got.dst!=want.dst||got.allocated!=want.allocated||got.freed!=want.freed||got.copy!=want.copy){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 1;}++total;
 }
 if(!f.eof()||seen.size()!=3)return 3;
 for(const auto& p:seen)if(p.second.size()!=32)return 3;
 std::cout<<"3 FDE-only particle manager dependencies, "<<total<<" conditional native/compiled comparisons; zero defined-root credit\n";
}
