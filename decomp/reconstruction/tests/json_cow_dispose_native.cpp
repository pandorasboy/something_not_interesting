#include "gt403/json_cow_dispose.hpp"
#include <fstream>
#include <iostream>
#include <string>
using namespace gt403::JsonCowDisposeModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-json-cow-dispose-v1")return 2;
 std::set<std::pair<U,U>> seen;U va,seed,kind,point,sentinel,root,sel,n;Addresses ptr{};f>>std::hex;
 while(f>>va>>seed>>kind>>point>>sentinel>>root>>sel>>ptr[0]>>ptr[1]>>ptr[2]>>ptr[3]>>n){
   if((va!=0xf1a410&&va!=0xf1b0b0&&va!=0xa6125c)||kind!=(va==0xf1a410?0U:va==0xf1b0b0?1U:2U)||seed>=64||n>3||!seen.emplace(va,seed).second)return 3;
   Tree nodes;
   for(U i=0;i<n;++i){U at;Node node{};if(!(f>>at>>node[0]>>node[1]>>node[2]>>node[3])||!nodes.emplace(at,node).second)return 3;}
   Bytes a{},want{};Blocks b{},wb{};
   for(auto& x:a)if(!(f>>x)||x>255)return 3;
   for(auto& c:b)for(auto& x:c)if(!(f>>x)||x>255)return 3;
   for(auto& x:want)if(!(f>>x)||x>255)return 3;
   for(auto& c:wb)for(auto& x:c)if(!(f>>x)||x>255)return 3;
   U count;if(!(f>>count)||count>3)return 3;std::vector<U> free_args(count);for(auto& x:free_args)if(!(f>>x))return 3;
   if(Destroy(a,b,ptr,kind,point,sentinel,root,nodes)!=free_args||a!=want||b!=wb){std::cerr<<"json dispose mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||seen.size()!=192)return 3;
 std::cout<<"3 independent json-cow-dispose models, 192 conditional native/compiled comparisons\n";
}
