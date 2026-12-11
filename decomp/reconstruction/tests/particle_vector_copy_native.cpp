#include "gt403/particle_vector_copy.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::ParticleVectorCopyModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-vector-copy-v1")return 2;
 std::set<std::pair<U,U>> seen;U va,seed,kind,n,fresh;f>>std::hex;
 while(f>>va>>seed>>kind){
   if(kind>1||va!=(kind?0xeb263c:0xeb252c)||seed>=32||!seen.emplace(va,seed).second)return 3;
   if(!(f>>n>>fresh)||n>4)return 3;
   std::array<U,3> controls{},counts{},want_ptr{},want_count{};Entries src{},want{};
   for(auto& x:controls)if(!(f>>x))return 3;
   for(auto& x:counts)if(!(f>>x))return 3;
   for(auto& a:src)for(auto& x:a)if(!(f>>x))return 3;
   for(auto& x:want_ptr)if(!(f>>x))return 3;
   for(auto& x:want_count)if(!(f>>x))return 3;
   for(U i=0;i<n;++i)for(auto& x:want[i])if(!(f>>x))return 3;
   auto got=kind?CopyAnimationVector(src,counts,n,fresh,controls):CopyCurveVector(src,counts,n,fresh,controls);
   if(got.pointers!=want_ptr||got.counts!=want_count||got.entries!=want){std::cerr<<"copy mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=64)return 3;
 std::cout<<"2 independent vector copy models, 64 native/compiled comparisons\n";
}
