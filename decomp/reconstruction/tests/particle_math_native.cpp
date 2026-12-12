#include "gt403/particle_math.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::ParticleMathModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-math-v1")return 2;
 std::set<std::pair<W,W>> seen;W va,seed,kind;f>>std::hex;
 while(f>>va>>seed>>kind){
   if(kind>1||va!=(kind?0xa563f4:0xd6fd38)||seed>=32||!seen.emplace(va,seed).second)return 3;
   std::array<W,3> got{},want{};
   if(kind){W ax,ay,bx,by,response,c180,pi;if(!(f>>ax>>ay>>bx>>by>>response>>c180>>pi))return 3;
     got=AngleBetweenPointsDegrees(ax,ay,bx,by,response,c180,pi);}
   else{W h,s,v,scale,turn,sixty;if(!(f>>h>>s>>v>>scale>>turn>>sixty))return 3;
     got=HSVToRGB(From(h),From(s),From(v),From(scale),From(turn),From(sixty));}
   for(auto& x:want)if(!(f>>x))return 3;
   if(got!=want){std::cerr<<"particle math mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=64)return 3;
 std::cout<<"2 independent particle-math models, 64 native/compiled comparisons\n";
}
