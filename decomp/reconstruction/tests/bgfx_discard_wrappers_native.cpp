#include "gt403/bgfx_discard_wrappers.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::BgfxDiscardWrappersModel;
using U=std::uint64_t;
int main(int argc,char** argv){
 if(argc!=3||std::stoull(argv[2])!=2)return 1;
 std::ifstream f(argv[1]);std::string magic;
 if(!(f>>magic)||magic!="gt403-bgfx-discard-wrappers-v1")return 2;
 f>>std::hex;std::map<U,std::set<U>> seen;U v,seed,x;
 while(f>>v){
  if(!(f>>seed)||(v!=0x16cc970&&v!=0x16d0c90)||seed>=32||!seen[v].insert(seed).second)return 3;
  Constants c{};Bytes obj{},want{};
  for(auto& a:c){if(!(f>>x)||x>255)return 4;a=static_cast<std::uint8_t>(x);}
  for(auto p:{&obj,&want})for(auto& a:*p){if(!(f>>x)||x>255)return 4;a=static_cast<std::uint8_t>(x);}
  Discard(obj,c);if(obj!=want){std::cerr<<"mismatch "<<v<<" "<<seed<<"\n";return 5;}
 }
 if(!f.eof()||seen.size()!=2)return 6;
 for(auto& a:seen)if(a.second.size()!=32)return 7;
 std::cout<<"models=2 comparisons=64\n";
}
