#include "gt403/shared_state_dispose.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::SharedStateDisposeModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-shared-state-dispose-v1")return 2;
 std::set<std::pair<U,U>> seen;U va,seed,kind,field,owned,point,ctrl,selector;f>>std::hex;
 while(f>>va>>seed>>kind>>field>>owned>>point>>ctrl>>selector){
   bool transform=va==0x1082960||va==0x10829cc;
   if((!transform&&va!=0x1123c48&&va!=0x1124038)||kind!=(va==0x1082960||va==0x1123c48)||seed>=64||field!=(transform?0x40U:0x68U)||owned!=(transform?0x10U:0U)||!seen.emplace(va,seed).second)return 3;
   Bytes a{},want{};Control c{},wc{};
   for(auto& v:a)if(!(f>>v)||v>255)return 3;
   for(auto& v:c)if(!(f>>v)||v>255)return 3;
   for(auto& v:want)if(!(f>>v)||v>255)return 3;
   for(auto& v:wc)if(!(f>>v)||v>255)return 3;
   U free_arg;if(!(f>>free_arg))return 3;
   if(Destroy(a,c,field,owned,point,ctrl)!=free_arg||a!=want||c!=wc){std::cerr<<"shared dispose mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=256)return 3;
 std::cout<<"4 independent shared-state-dispose models, 256 conditional native/compiled comparisons\n";
}
