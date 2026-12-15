#include "gt403/string_map_equality.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <cstdint>
int main(int argc,char** argv){
 if(argc!=3)return 2;
 const unsigned lane=std::stoul(argv[2]);if(lane>1)return 2;
 const unsigned count=lane?4:3;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-string-map-equality-v1")return 2;
 std::set<std::pair<std::uint64_t,std::uint64_t>> seen;std::set<std::uint64_t> roots;
 std::uint64_t va,seed,nl,nr;f>>std::hex;
 while(f>>va>>seed){
  if(seed>=32||!seen.emplace(va,seed).second)return 3;
  roots.insert(va);unsigned op,expected;
  if(!(f>>op>>nl>>nr)||op>2||nl>7||nr>7||(op==0)!=(lane==0)||(op==1&&nl>nr)||(op==2&&(nl!=1||nr!=1)))return 3;
  std::vector<gt403::StringMapEqualityModel::Entry> a(nl),b(nr);
  auto read=[&](std::string& s){std::uint64_t len;if(!(f>>len)||len>32)return false;for(std::uint64_t j=0;j<len;++j){unsigned c;if(!(f>>c)||c>255)return false;s.push_back(static_cast<char>(c));}return true;};
  for(auto& x:a)if(!read(x.first)||!read(x.second))return 3;
  for(auto& x:b)if(!read(x.first)||!read(x.second))return 3;
  if(!(f>>expected)||expected>1)return 3;
  if(gt403::StringMapEqualityModel::Equal(a,b,op)!=static_cast<bool>(expected)){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots.size()!=count||seen.size()!=count*32)return 3;
 std::cout<<"models="<<count<<" comparisons="<<count*32<<"\n";
}
