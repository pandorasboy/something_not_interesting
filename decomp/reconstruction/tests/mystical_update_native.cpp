#include "gt403/mystical_update.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::MysticalUpdateModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-mystical-update-v1")return 2;
 const std::map<U,U> roots={{0x117d59c,0},{0x117d430,1},{0x117bc9c,2},{0x117bfcc,3},{0x117bc70,4}};
 std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
 while(f>>va>>seed>>kind){
  auto it=roots.find(va);if(it==roots.end()||kind!=it->second||seed>=32||!seen[va].insert(seed).second)return 3;
  Input x{};Result want{};for(auto& v:x)if(!(f>>v))return 3;for(auto& v:want)if(!(f>>v))return 3;
  auto got=Evaluate(kind,x);if(got!=want){std::cerr<<"mismatch "<<std::hex<<va<<" "<<seed;for(unsigned i=0;i<got.size();++i)if(got[i]!=want[i])std::cerr<<" ["<<i<<"] "<<got[i]<<"!="<<want[i];std::cerr<<"\n";return 1;}++total;
 }
 if(!f.eof()||seen.size()!=roots.size())return 3;
 for(const auto& p:seen)if(p.second.size()!=32)return 3;
 std::cout<<seen.size()<<" independent mystical-update models, "<<total<<" native/compiled comparisons\n";
}
