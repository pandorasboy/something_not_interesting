#include "gt403/particle_emission.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::ParticleEmissionModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-emission-v1")return 2;
 std::set<U> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
 while(f>>va>>seed>>kind){
  if(va!=0xf1f898||kind!=0||seed>=32||!seen.insert(seed).second)return 3;
  W count,n;U def,alpha;Emitter e{},want_e{};Pool p{},want{};std::array<W,2> v{};
  if(!(f>>count>>n>>def>>alpha))return 3;
  for(auto& x:v)if(!(f>>x))return 3;
  for(auto& x:e)if(!(f>>x))return 3;
  for(auto& a:p)for(auto& x:a)if(!(f>>x)||x>255)return 3;
  for(auto& x:want_e)if(!(f>>x))return 3;
  for(auto& a:want)for(auto& x:a)if(!(f>>x)||x>255)return 3;
  EmitWithOverride(p,e,count,n,def,alpha,v);
  if(p!=want||e!=want_e){std::cerr<<"emission mismatch "<<seed<<"\n";return 1;}++total;
 }
 if(!f.eof()||seen.size()!=32)return 3;
 std::cout<<"1 independent particle-emission models, "<<total<<" native/compiled comparisons\n";
}
