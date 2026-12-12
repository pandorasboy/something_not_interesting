#include "gt403/thread_base_dispose.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::ThreadBaseDisposeModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-thread-base-dispose-v1")return 2;
 std::set<std::pair<U,U>> seen;U va,seed,kind,field,owned,point,ctrl,selector;f>>std::hex;
 while(f>>va>>seed>>kind>>field>>owned>>point>>ctrl>>selector){
   if((va!=0x121ce7c&&va!=0x9dd348)||kind!=(va==0x121ce7c)||seed>=64||field!=0x10||owned!=0||!seen.emplace(va,seed).second)return 3;
   Bytes a{},want{};Control c{},wc{};
   for(auto& v:a)if(!(f>>v)||v>255)return 3;
   for(auto& v:c)if(!(f>>v)||v>255)return 3;
   for(auto& v:want)if(!(f>>v)||v>255)return 3;
   for(auto& v:wc)if(!(f>>v)||v>255)return 3;
   U free_arg;if(!(f>>free_arg))return 3;
   if(Destroy(a,c,field,owned,point,ctrl)!=free_arg||a!=want||c!=wc){std::cerr<<"shared dispose mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=128)return 3;
 std::cout<<"2 independent thread-base-dispose models, 128 conditional native/compiled comparisons\n";
}
