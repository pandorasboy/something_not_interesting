#include "gt403/particle_lifecycle.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::ParticleLifecycleModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-lifecycle-v1")return 2;
 const std::map<U,U> roots={{0xbadd74,0},{0xf1f72c,1},{0xbae128,2}};
 std::map<U,std::set<U>> seen;U va,seed,kind,index,enable;W delta,denom;unsigned total=0;f>>std::hex;
 while(f>>va>>seed>>kind>>index>>enable>>delta>>denom){
  auto it=roots.find(va);if(it==roots.end()||kind!=it->second||seed>=32||index>=32||enable>1||!seen[va].insert(seed).second)return 3;
  Defaults d{};Handle h{},want_h{};Pool p{},want{};
  for(auto& v:d)if(!(f>>v)||v>255)return 3;
  for(auto& v:h)if(!(f>>v))return 3;
  for(auto& e:p)for(auto& v:e)if(!(f>>v)||v>255)return 3;
  for(auto& v:want_h)if(!(f>>v))return 3;
  for(auto& e:want)for(auto& v:e)if(!(f>>v)||v>255)return 3;
  Evaluate(kind,p,h,index,enable,delta,denom,d);
  if(p!=want||h!=want_h){std::cerr<<"mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}++total;
 }
 if(!f.eof()||seen.size()!=roots.size())return 3;
 for(const auto& p:seen)if(p.second.size()!=32)return 3;
 std::cout<<seen.size()<<" independent particle-lifecycle models, "<<total<<" native/compiled comparisons\n";
}
