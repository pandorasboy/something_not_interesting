#include "gt403/particle_emitter_growth.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::ParticleEmitterGrowthModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-emitter-growth-v1")return 2;
 std::set<U> seen;U va,seed,kind;f>>std::hex;
 while(f>>va>>seed>>kind){
   if(va!=0xe04074||kind!=1||seed>=32||!seen.insert(seed).second)return 3;
   Two ns{},sizes{},caps{},oldptr{},ptr{};Counts counts{},wc{};std::array<U,3> controls{};
   for(auto* a:{&ns,&sizes,&caps,&oldptr,&ptr})for(auto& x:*a)if(!(f>>x))return 3;
   for(auto& x:controls)if(!(f>>x))return 3;
   for(auto& x:counts)if(!(f>>x))return 3;
   Bytes src(0x288),dst(src.size()),want(src.size());
   for(auto* a:{&src,&dst})for(auto& x:*a)if(!(f>>x)||x>255)return 3;
   Both s{},old{},fresh{},wo{},wf{};
   for(auto* b:{&s,&old})for(auto& a:*b)for(auto& pair:a)for(auto& x:pair)if(!(f>>x))return 3;
   for(auto& x:want)if(!(f>>x)||x>255)return 3;
   for(auto& x:wc)if(!(f>>x))return 3;
   for(auto* b:{&wo,&wf})for(auto& a:*b)for(auto& pair:a)for(auto& x:pair)if(!(f>>x))return 3;
   Evaluate(dst,src,old,fresh,s,counts,ns,sizes,caps,oldptr,ptr,controls);
   if(dst!=want||counts!=wc||old!=wo||fresh!=wf){std::cerr<<"emitter growth mismatch "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=32)return 3;
 std::cout<<"1 emitter assignment growth domain extension, 32 native/compiled comparisons, zero new root credit\n";
}
