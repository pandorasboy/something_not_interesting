#include "gt403/inline_shared_dispose.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::InlineSharedDisposeModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-inline-shared-dispose-v1")return 2;
 std::set<std::pair<U,U>> seen;U va,seed,kind,point,vec,n,selector;std::array<U,2> ptr{};f>>std::hex;
 while(f>>va>>seed>>kind>>point>>vec>>n>>selector>>ptr[0]>>ptr[1]){
   if((va!=0xa4b1fc&&va!=0xf1acc8)||kind!=(va==0xf1acc8)||seed>=64||!seen.emplace(va,seed).second)return 3;
   Bytes a{},want{};Vector v{};std::array<Control,2> c{},wc{};
   for(auto& x:a)if(!(f>>x)||x>255)return 3;
   for(auto& x:v)if(!(f>>x)||x>255)return 3;
   for(auto& b:c)for(auto& x:b)if(!(f>>x)||x>255)return 3;
   for(auto& x:want)if(!(f>>x)||x>255)return 3;
   for(auto& b:wc)for(auto& x:b)if(!(f>>x)||x>255)return 3;
   U free_arg;if(!(f>>free_arg))return 3;
   if(Dispose(a,v,c,ptr,kind,point,vec,n)!=free_arg||a!=want||c!=wc){std::cerr<<"inline dispose mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=128)return 3;
 std::cout<<"2 independent inline-shared-dispose models, 128 conditional native/compiled comparisons\n";
}
