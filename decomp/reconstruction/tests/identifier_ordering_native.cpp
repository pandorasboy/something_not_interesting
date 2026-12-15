#include "gt403/identifier_ordering.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
int main(int argc,char** argv){
 if(argc!=3)return 2;
 const unsigned lane=std::stoul(argv[2]);if(lane>1)return 2;
 const unsigned count=lane?8:7;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-identifier-ordering-v1")return 2;
 std::set<std::pair<std::uint64_t,std::uint64_t>> seen;std::set<std::uint64_t> roots;
 std::uint64_t va,seed,n;f>>std::hex;
 while(f>>va>>seed){
  if(seed>=32||!seen.emplace(va,seed).second)return 3;
  roots.insert(va);unsigned op;std::uint32_t expected;std::string a,b;
  auto read=[&](std::string& s,std::uint64_t len){if(len>32)return false;for(std::uint64_t j=0;j<len;++j){unsigned c;if(!(f>>c)||c>255||(lane&&(c==0||c>=128)))return false;s.push_back(static_cast<char>(c));}return true;};
  if(!(f>>op>>n)||op>3||(op>=2)!=static_cast<bool>(lane)||!read(a,n)||!(f>>n)||!read(b,n)||!(f>>expected))return 3;
  if(gt403::IdentifierOrderingModel::Compare(a,b,op)!=expected){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots.size()!=count||seen.size()!=count*32)return 3;
 std::cout<<"models="<<count<<" comparisons="<<count*32<<"\n";
}
