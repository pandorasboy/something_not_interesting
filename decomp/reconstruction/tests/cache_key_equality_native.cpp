#include "gt403/cache_key_equality.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <cstdint>
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-cache-key-equality-v1")return 2;
 std::uint64_t va,seed,kind,aTag,bTag,n,expected;
 std::set<std::pair<std::uint64_t,std::uint64_t>> seen;
 std::set<std::uint64_t> roots;
 f>>std::hex;
 while(f>>va>>seed>>kind>>aTag>>bTag>>n){
  if(seed>=32||kind>2||aTag>0xffffffff||bTag>0xffffffff||n>32||!seen.emplace(va,seed).second)return 3;
  roots.insert(va);std::string a,b;
  auto read=[&](std::string& s,std::uint64_t len){if(len>32)return false;for(std::uint64_t j=0;j<len;++j){unsigned c;if(!(f>>c)||c==0||c>=128)return false;s.push_back(static_cast<char>(c));}return true;};
  if(!read(a,n)||!(f>>n)||!read(b,n)||!(f>>expected)||expected>1)return 3;
  const bool got=gt403::CacheKeyEqualityModel::Equal(a,b,static_cast<std::uint32_t>(aTag),static_cast<std::uint32_t>(bTag),kind==2);
  if(got!=static_cast<bool>(expected)){std::cerr<<"mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots.size()!=19||seen.size()!=608)return 3;
 std::cout<<"models=19 comparisons=608\n";
}
