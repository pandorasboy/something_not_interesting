#include "gt403/particle_settings_copy.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::ParticleSettingsCopyModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-particle-settings-copy-v1")return 2;
 std::set<std::pair<U,U>> seen;U va,seed,kind;f>>std::hex;
 while(f>>va>>seed>>kind){
   if(kind>1||va!=(kind?0xe04074:0xeb2248)||seed>=32||!seen.emplace(va,seed).second)return 3;
   Two ns{},sizes{},caps{},ptr{};Counts counts{},want_counts{};std::array<U,3> controls{};
   for(auto* a:{&ns,&sizes,&caps,&ptr})for(auto& x:*a)if(!(f>>x))return 3;
   for(auto& x:controls)if(!(f>>x))return 3;
   for(auto& x:counts)if(!(f>>x))return 3;
   Bytes src(kind?0x288:0x1c0),dst(src.size()),want(src.size());
   for(auto* a:{&src,&dst})for(auto& x:*a)if(!(f>>x)||x>255)return 3;
   Both s{},d{},want_d{};
   for(auto* b:{&s,&d})for(auto& a:*b)for(auto& pair:a)for(auto& x:pair)if(!(f>>x))return 3;
   for(auto& x:want)if(!(f>>x)||x>255)return 3;
   for(auto& x:want_counts)if(!(f>>x))return 3;
   for(auto& a:want_d)for(auto& pair:a)for(auto& x:pair)if(!(f>>x))return 3;
   Evaluate(kind!=0,dst,src,d,s,counts,ns,sizes,caps,ptr,controls);
   if(dst!=want||counts!=want_counts||d!=want_d){std::cerr<<"settings/emitter mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=64)return 3;
 std::cout<<"2 independent settings/emitter models, 64 native/compiled comparisons\n";
}
