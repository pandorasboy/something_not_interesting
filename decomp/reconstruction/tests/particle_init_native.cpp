#include "gt403/particle_init.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::ParticleInitModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-init-v1")return 2;
 std::map<U,std::set<U>> seen;U va,seed,kind,index;W type,duration,looping;unsigned total=0;f>>std::hex;
 const std::map<U,U> roots={{0xf1bd18,0},{0xbada64,1},{0xbadba0,2},{0xbadc68,3}};
 while(f>>va>>seed>>kind>>index>>type>>duration>>looping){
  auto it=roots.find(va);if(it==roots.end()||kind!=it->second||seed>=32||index>=32||!seen[va].insert(seed).second)return 3;
  Pair pos{},offset{};Triple color{};Defaults d{};Handle h{},want_h{};Extra extra{},want_extra{};Pool p{},want{};W ret;
  for(auto& v:pos)if(!(f>>v))return 3;
  for(auto& v:offset)if(!(f>>v))return 3;
  for(auto& v:color)if(!(f>>v))return 3;
  for(auto& v:d)if(!(f>>v)||v>255)return 3;
  for(auto& v:h)if(!(f>>v))return 3;
  for(auto& v:extra)if(!(f>>v)||v>255)return 3;
  for(auto& e:p)for(auto& v:e)if(!(f>>v)||v>255)return 3;
  if(!(f>>ret))return 3;
  for(auto& v:want_h)if(!(f>>v))return 3;
  for(auto& v:want_extra)if(!(f>>v)||v>255)return 3;
  for(auto& e:want)for(auto& v:e)if(!(f>>v)||v>255)return 3;
  W got=Evaluate(kind,p,extra,h,index,type,pos,duration,looping,offset,color,d);
  if(got!=ret||p!=want||extra!=want_extra||h!=want_h){std::cerr<<"mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}++total;
 }
 if(!f.eof()||seen.size()!=4)return 3;
 for(const auto& p:seen)if(p.second.size()!=32)return 3;
 std::cout<<seen.size()<<" independent particle-init models, "<<total<<" native/compiled comparisons\n";
}
