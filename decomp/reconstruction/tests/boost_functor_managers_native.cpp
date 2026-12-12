#include "gt403/boost_functor_managers.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::BoostFunctorManagersModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-boost-functor-managers-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,op,src_at,query_at,name_at,tag_at,type_at,n;f>>std::hex;
 while(f>>va>>seed>>op>>src_at>>query_at>>name_at>>tag_at>>type_at>>n){
   if(seed>=24||n<1||n>256||!seen.emplace(va,seed).second)return 3;
   roots.insert(va);String tag(n);for(auto& x:tag)if(!(f>>x)||x>255)return 3;
   if(!(f>>n)||n<1||n>256)return 3;
   String name(n);for(auto& x:name)if(!(f>>x)||x>255)return 3;
   Bytes src{},dst{},query{},want{};
   for(auto& x:src)if(!(f>>x)||x>255)return 3;
   for(auto& x:dst)if(!(f>>x)||x>255)return 3;
   for(auto& x:query)if(!(f>>x)||x>255)return 3;
   for(auto& x:want)if(!(f>>x)||x>255)return 3;
   ManageSmallFunctor(src,dst,query,op,src_at,query_at,name_at,tag_at,type_at,tag,name);
   if(dst!=want){std::cerr<<"boost manager mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots.size()!=88||seen.size()!=2112)return 3;
 std::cout<<"88 independent boost-functor-managers models, 2112 conditional native/compiled comparisons\n";
}
