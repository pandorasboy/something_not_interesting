#include "gt403/particle_vector.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::ParticleVectorModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-vector-v1")return 2;
 const std::map<U,U> roots={{0xe2e440,0},{0xe2e964,1},{0xfb7408,2}};
 std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
 while(f>>va>>seed>>kind){
  auto it=roots.find(va);if(it==roots.end()||it->second!=kind||seed>=32||!seen[va].insert(seed).second)return 3;
  if(kind==2){W id,alpha,want;if(!(f>>id>>alpha>>want)||Paintball(id,alpha)!=want)return 1;}
  else{
   U n,size,cap,self,want_n;Counts c{},controls{},want_c{};Entries dst{},src{},want{};
   if(!(f>>n>>size>>cap>>self)||self>1)return 3;
   for(auto& v:controls)if(!(f>>v))return 3;
   for(auto& v:c)if(!(f>>v))return 3;
   for(auto& p:dst)for(auto& v:p)if(!(f>>v))return 3;
   for(auto& p:src)for(auto& v:p)if(!(f>>v))return 3;
   if(!(f>>want_n))return 3;
   for(auto& v:want_c)if(!(f>>v))return 3;
   for(auto& p:want)for(auto& v:p)if(!(f>>v))return 3;
   Assign(dst,src,c,n,size,cap,controls,bool(self));
   if(n!=want_n||c!=want_c||dst!=want){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 1;}
  }++total;
 }
 if(!f.eof()||seen.size()!=3)return 3;
 for(const auto& p:seen)if(p.second.size()!=32)return 3;
 std::cout<<seen.size()<<" independent particle-vector models, "<<total<<" native/compiled comparisons\n";
}
