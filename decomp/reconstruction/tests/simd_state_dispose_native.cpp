#include "gt403/scalar_state_dispose.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <map>
#include <string>
using namespace gt403::ScalarStateDisposeModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-simd-state-dispose-v1")return 2;
 std::set<std::pair<U,U>> seen;std::map<U,U> counts;U va,seed,kind,field,count;f>>std::hex;
 while(f>>va>>seed>>kind>>field>>count){
   if((va!=0x1156978&&va!=0x1156bf0)||kind!=(va==0x1156978)||seed>=32||field!=24||count!=2||!seen.emplace(va,seed).second)return 3;
   Stores stores{};for(U i=0;i<count;++i)for(auto& v:stores[i])if(!(f>>v))return 3;
   Bytes a{},want{};
   for(auto* b:{&a,&want})for(auto& v:*b)if(!(f>>v)||v>255)return 3;
   U free_arg;if(!(f>>free_arg))return 3;
   U got=kind?DisposeEmbedded(a,field,count,stores):DestroyState(a,16,field,count,stores);
   if(a!=want||got!=free_arg){std::cerr<<"scalar dispose mismatch "<<va<<" "<<seed<<"\n";return 1;}
   ++counts[va];
 }
 if(!f.eof()||seen.size()!=64||counts.size()!=2)return 3;
 for(auto x:counts)if(x.second!=32)return 3;
 std::cout<<"2 independent simd-state-dispose models, 64 conditional native/compiled comparisons\n";
}
