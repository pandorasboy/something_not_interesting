#include "gt403/particle_vector_growth.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::ParticleVectorGrowthModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-vector-growth-v1")return 2;
 std::set<std::pair<U,U>> seen;U va,seed,kind,n,size,cap,oldptr,fresh;f>>std::hex;
 while(f>>va>>seed>>kind){
   if(kind>1||va!=(kind?0xe2e964:0xe2e440)||seed>=32||!seen.emplace(va,seed).second)return 3;
   if(!(f>>n>>size>>cap>>oldptr>>fresh)||n>cap||cap>=size||size>4)return 3;
   std::array<U,3> controls{},counts{},wp{},wc{};Entries src{},old{},wf{},wo{};
   for(auto& x:controls)if(!(f>>x))return 3;
   for(auto& x:counts)if(!(f>>x))return 3;
   for(auto* e:{&src,&old})for(auto& a:*e)for(auto& x:a)if(!(f>>x))return 3;
   for(auto& x:wp)if(!(f>>x))return 3;
   for(auto& x:wc)if(!(f>>x))return 3;
   for(auto* e:{&wf,&wo})for(auto& a:*e)for(auto& x:a)if(!(f>>x))return 3;
   auto r=Grow(src,old,counts,n,size,cap,oldptr,fresh,controls);
   if(r.pointers!=wp||r.counts!=wc||r.fresh!=wf||r.old!=wo){std::cerr<<"growth mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=64)return 3;
 std::cout<<"2 vector growth domain extensions, 64 native/compiled comparisons, zero new root credit\n";
}
