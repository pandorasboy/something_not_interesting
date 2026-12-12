#include "gt403/avatar_clothing_end_families.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::AvatarClothingEndFamiliesModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-avatar-clothing-end-families-v1")return 2;
 f>>std::hex;std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,receiver,avatar,target;
 while(f>>va>>seed>>receiver>>avatar>>target){
  if(seed>=16||!seen.emplace(va,seed).second)return 3;
  roots.insert(va);Bytes object(64),want(64);
  for(auto p:{&object,&want})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  U n;if(!(f>>n)||n>1)return 3;
  std::vector<Dispatch> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 3;
  auto got=EndBeforeDispatch(object,receiver,avatar,target);
  if(got!=events||object!=want){std::cerr<<"clothing end mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots.empty()||seen.size()!=roots.size()*16)return 3;
 std::cout<<roots.size()<<" independent avatar-clothing-end-families models, "<<seen.size()<<" conditional native/compiled comparisons\n";
}
