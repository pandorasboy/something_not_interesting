#include "gt403/vector_capacity_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <array>
#include <string>
using namespace gt403::VectorCapacityFamiliesModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-vector-capacity-families-v1")return 2;
 f>>std::hex;std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,stride,limit,begin,end,n;
 while(f>>va>>seed>>stride>>limit>>begin>>end>>n){
  if(seed>=16||!seen.emplace(va,seed).second)return 3;
  roots.insert(va);std::array<U,32> object{},want{};
  for(auto& x:object)if(!(f>>x)||x>255)return 3;
  U expected;if(!(f>>expected))return 3;
  for(auto& x:want)if(!(f>>x)||x>255)return 3;
  auto get=[&](unsigned off){U v=0;for(unsigned i=0;i<8;i++)v|=object[off+i]<<(i*8);return v;};
  if(get(0)!=begin||get(8)!=end||get(16)!=end||object!=want||CheckLenNonthrowing(begin,end,stride,limit,n)!=expected){std::cerr<<"capacity mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots.empty()||seen.size()!=roots.size()*16)return 3;
 std::cout<<roots.size()<<" independent vector-capacity-families models, "<<seen.size()<<" conditional native/compiled comparisons\n";
}
