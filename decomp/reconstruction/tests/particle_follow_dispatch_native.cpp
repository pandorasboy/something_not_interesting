#include "gt403/particle_follow_dispatch.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::ParticleFollowDispatchModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-follow-dispatch-v1")return 2;
 std::set<U> seen;U va,seed,kind;W type,id;unsigned total=0;f>>std::hex;
 while(f>>va>>seed>>kind>>type>>id){
  if(va!=0xbadf94||kind>2||seed>=32||!seen.insert(seed).second)return 3;
  Handle h{};Capture c{};Vars v{},want{};U invoked;
  for(auto& x:h)if(!(f>>x))return 3;
  for(auto& x:c)if(!(f>>x))return 3;
  for(auto& x:v)if(!(f>>x))return 3;
  for(auto& x:want)if(!(f>>x))return 3;
  if(!(f>>invoked)||invoked>1)return 3;
  bool actual=Dispatch(v,c,h,type,id,kind);
  if(v!=want||actual!=bool(invoked)){std::cerr<<"mismatch "<<std::hex<<seed<<"\n";return 1;}++total;
 }
 if(!f.eof()||seen.size()!=32)return 3;
 std::cout<<"1 independent particle-follow-dispatch models, "<<total<<" native/compiled comparisons\n";
}
