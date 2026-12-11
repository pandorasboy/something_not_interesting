#include "gt403/particle_emission_array.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::ParticleEmissionArrayModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-emission-array-v1")return 2;
 std::set<U> seen;U va,seed,typ;f>>std::hex;
 constexpr std::array<U,5> types={7,63,143,39,47};
 while(f>>va>>seed>>typ){
  if(va!=0xf1f898||seed>=160||typ!=types[seed/32]||!seen.insert(seed).second)return 3;
  W count,n;U def,emitter;std::array<U,4> arm{},ptr{};Emitter e{},want_e{};Pool p{},want{};Arrays arrays{},want_arrays{};std::array<W,2> v{};
  if(!(f>>count>>n>>def>>emitter))return 3;
  for(auto& x:arm)if(!(f>>x))return 3;
  for(auto& x:ptr)if(!(f>>x))return 3;
  for(auto& x:v)if(!(f>>x))return 3;
  for(auto& x:e)if(!(f>>x))return 3;
  if(e[0]!=typ)return 3;
  for(auto& a:p)for(auto& x:a)if(!(f>>x)||x>255)return 3;
  for(auto& x:want_e)if(!(f>>x))return 3;
  for(auto& a:want)for(auto& x:a)if(!(f>>x)||x>255)return 3;
  for(auto& a:want_arrays)for(auto& x:a)if(!(f>>x)||x>255)return 3;
  Emit(p,arrays,e,count,n,def,emitter,arm,ptr,v);
  if(p!=want||e!=want_e||arrays!=want_arrays){std::cerr<<"array emission mismatch "<<typ<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=160)return 3;
 std::cout<<"5 emission domain extensions, 160 native/compiled comparisons, zero new root credit\n";
}
