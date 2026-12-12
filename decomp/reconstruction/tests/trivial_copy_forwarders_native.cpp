#include "gt403/trivial_copy_forwarders.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::TrivialCopyForwardersModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-trivial-copy-forwarders-v1")return 2;
 f>>std::hex;std::set<std::pair<U,U>> seen;std::map<U,U> kinds;U va,seed,kind,back,stride,src,dst,n,target,length;
 while(f>>va>>seed>>kind>>back>>stride>>src>>dst>>n>>target>>length){
  if(seed>=16||kind>1||back>1||!stride||stride>4096||length!=12*stride||n>4||!seen.emplace(va,seed).second||kinds.emplace(va,kind).first->second!=kind)return 3;
  Bytes bytes(length),want(length);U result,count;
  for(auto& x:bytes)if(!(f>>x)||x>255)return 3;
  if(!(f>>result))return 3;
  for(auto& x:want)if(!(f>>x)||x>255)return 3;
  if(!(f>>count)||count>4)return 3;
  std::vector<Event> events(count);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 3;
  auto got=Copy(bytes,kind,back,stride,src,dst,n,target);
  if(got.value!=result||got.events!=events||bytes!=want){std::cerr<<"copy mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 std::array<U,2> counts{};for(auto p:kinds)++counts[p.second];
 if(!f.eof()||counts!=std::array<U,2>{0,55}||seen.size()!=880)return 3;
 std::cout<<"55 independent trivial-copy-forwarders models, 880 conditional native/compiled comparisons\n";
}
