#include "gt403/particle_v2_state.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::ParticleV2StateModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-v2-state-v1")return 2;
 const std::map<U,U> roots={{0xfbb06c,0},{0xfbb420,1},{0xbad9d4,2},{0xfbc964,3}};
 std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
 while(f>>va>>seed>>kind){
  auto it=roots.find(va);if(it==roots.end()||kind!=it->second||seed>=32||!seen[va].insert(seed).second)return 3;
  if(kind==3){W ax,ay,bx,by,want;if(!(f>>ax>>ay>>bx>>by>>want)||Cross(ax,ay,bx,by)!=want)return 1;}
  else{
   U constant;W n,index,type,ret;std::array<W,5> q{};Strong c{},want_c{};Pool p{},want{};Links links{};Lengths lens{};
   if(!(f>>constant>>n>>index>>type))return 3;
   for(auto& v:q)if(!(f>>v))return 3;
   for(auto& v:c)if(!(f>>v))return 3;
   for(auto& a:lens)for(auto& v:a)if(!(f>>v))return 3;
   for(auto& a:links)for(auto& v:a)if(!(f>>v))return 3;
   for(auto& a:p)for(auto& v:a)if(!(f>>v)||v>255)return 3;
   if(!(f>>ret))return 3;
   for(auto& v:want_c)if(!(f>>v))return 3;
   for(auto& a:want)for(auto& v:a)if(!(f>>v)||v>255)return 3;
   if(Evaluate(kind,p,c,links,lens,constant,n,index,type,q)!=ret||p!=want||c!=want_c){std::cerr<<"mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
  }
  ++total;
 }
 if(!f.eof()||seen.size()!=4)return 3;
 for(const auto& p:seen)if(p.second.size()!=32)return 3;
 std::cout<<seen.size()<<" independent particle-v2-state models, "<<total<<" native/compiled comparisons\n";
}
