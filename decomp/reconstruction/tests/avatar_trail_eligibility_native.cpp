#include "gt403/avatar_trail_eligibility.hpp"
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using U=std::uint64_t;
float fp(U v){const auto w=static_cast<std::uint32_t>(v);float x;std::memcpy(&x,&w,4);return x;}
int main(int argc,char** argv){
 if(argc!=3||std::stoull(argv[2])!=2)return 1;
 std::ifstream f(argv[1]);std::string magic;
 if(!(f>>magic)||magic!="gt403-avatar-trail-eligibility-v1")return 2;
 f>>std::hex;std::map<U,std::set<U>> seen;U v,s,p,x,y,a,b,w;
 while(f>>v){
  if(!(f>>s>>p>>x>>y>>a>>b>>w)||(v!=0x104550c&&v!=0x1050184)||s>=32||p>1||x>0xffffffff||y>0xffffffff||a>255||b>255||w>1||!seen[v].insert(s).second)return 3;
  if(gt403::AvatarTrailEligibilityModel::CanEmit(bool(p),fp(x),fp(y),a,b)!=bool(w))return 4;
 }
 if(!f.eof()||seen.size()!=2)return 5;
 for(auto& item:seen)if(item.second.size()!=32)return 6;
 std::cout<<"models=2 comparisons=64\n";
}
