#include "gt403/particle_random_shrink.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::ParticleRandomShrinkModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-random-shrink-v1")return 2;
 std::set<std::pair<U,U>> seen;U va,seed,kind;f>>std::hex;
 while(f>>va>>seed>>kind){
   if(kind>1||va!=(kind?0xfbc5b0:0xa57478)||seed>=32||!seen.emplace(va,seed).second)return 3;
   W response,k,threshold,minimum,lo,hi;
   if(!(f>>response>>k>>threshold>>minimum>>lo>>hi))return 3;
   if(kind){
     Bytes a{},want{};
     for(auto* b:{&a,&want})for(auto& x:*b)if(!(f>>x)||x>255)return 3;
     UpdateRandomShrinkFromRandResponse(a,threshold,minimum,k,response);
     if(a!=want){std::cerr<<"shrink mismatch "<<seed<<"\n";return 1;}
   }else{
     W want;if(!(f>>want))return 3;
     if(RangeFromRandResponse(lo,hi,k,response)!=want){std::cerr<<"range mismatch "<<seed<<"\n";return 1;}
   }
 }
 if(!f.eof()||seen.size()!=64)return 3;
 std::cout<<"2 independent particle-random-shrink models, 64 conditional native/compiled comparisons\n";
}
