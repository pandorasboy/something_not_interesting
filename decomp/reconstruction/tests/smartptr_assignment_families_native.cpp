#include "gt403/smartptr_assignment_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::SmartPtrAssignmentFamiliesModel;
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-smartptr-assignment-families-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,base;std::array<U,2> ptr{};f>>std::hex;
 while(f>>va>>seed>>base>>ptr[0]>>ptr[1]){
   if(seed>=16||!seen.emplace(va,seed).second)return 3;
   roots.insert(va);Bytes self{},source{},want{};Controls blocks{},wb{};
   for(auto& x:self)if(!(f>>x)||x>255)return 3;
   for(auto& x:source)if(!(f>>x)||x>255)return 3;
   for(auto& b:blocks)for(auto& x:b)if(!(f>>x)||x>255)return 3;
   for(auto& x:want)if(!(f>>x)||x>255)return 3;
   for(auto& b:wb)for(auto& x:b)if(!(f>>x)||x>255)return 3;
   U out;if(!(f>>out))return 3;
   if(Assign(self,source,blocks,ptr,base)!=out||self!=want||blocks!=wb){std::cerr<<"SmartPtr assignment mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots.size()!=67||seen.size()!=1072)return 3;
 std::cout<<"67 independent smartptr-assignment-families models, 1072 conditional native/compiled comparisons\n";
}
