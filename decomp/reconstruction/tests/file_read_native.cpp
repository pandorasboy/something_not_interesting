#include "gt403/file_read.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::FileReadModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-file-read-v1")return 2;
 const std::map<unsigned,unsigned> widths={{0xabba58,0},{0xa63d48,4},{0xa63d78,4},{0xa63da8,1},{0xa63dd8,4},{0xa63e08,8},{0xa63e38,12},{0xa63e68,16}};
 std::set<std::pair<unsigned,unsigned>> seen;unsigned va,seed,width,n,delivered,want_ret;std::uint64_t handle;f>>std::hex;
 while(f>>va>>seed>>width>>n>>handle>>delivered){
   if(!widths.count(va)||widths.at(va)!=width||seed>=32||!seen.emplace(va,seed).second||(width&&width!=n))return 3;
   Source source{};Bytes dst{},want{};
   for(auto& v:source)if(!(f>>v)||v>255)return 3;
   for(auto& v:dst)if(!(f>>v)||v>255)return 3;
   if(!(f>>want_ret))return 3;
   for(auto& v:want)if(!(f>>v)||v>255)return 3;
   auto ret=width?Load(dst,width,handle,source,delivered):ReadFile(dst,n,handle,source,delivered);
   if(ret!=want_ret||dst!=want){std::cerr<<"file read mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=8*32)return 3;
 std::cout<<"8 independent file-read models, 256 conditional native/compiled comparisons\n";
}
