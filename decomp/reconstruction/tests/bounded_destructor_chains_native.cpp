#include "gt403/bounded_destructor_chains.hpp"
#include <fstream>
#include <iostream>
#include <string>
using namespace gt403::BoundedDestructorChainsModel;
int main(int argc,char** argv){
 if(argc!=3)return 2;
 const U roots=std::stoull(argv[2]);if(roots<1||roots>17)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-bounded-destructor-chains-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> addresses;U va,seed,kind,base,final,n;
 f>>std::hex;
 while(f>>va>>seed>>kind>>base>>final>>n){
  if(kind>3||seed>=32||!n||n>8||!seen.emplace(va,seed).second)return 3;
  addresses.insert(va);Regions a,want;
  for(auto p:{&a,&want})for(U j=0;j<n;++j){
   U at,len;if(!(f>>at>>len)||!len||len>0x100)return 3;
   Bytes b(len);for(auto& x:b)if(!(f>>x)||x>255)return 3;
   if(!p->emplace(at,std::move(b)).second)return 3;
  }
  U count;if(!(f>>count)||count>7)return 3;
  std::vector<U> events(count);for(auto& e:events)if(!(f>>e))return 3;
  if(Destroy(a,kind,base,final)!=events||a!=want){std::cerr<<"destructor mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||addresses.size()!=roots||seen.size()!=32*roots)return 3;
 std::cout<<"models="<<roots<<" comparisons="<<32*roots<<"\n";
}
