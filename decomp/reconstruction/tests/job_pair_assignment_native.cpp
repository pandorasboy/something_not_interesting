#include "gt403/job_pair_assignment.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::JobPairAssignmentModel;
int main(int argc,char** argv){
 if(argc!=3||std::stoull(argv[2])!=1)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-job-pair-assignment-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,base;std::array<U,2> ptr{};f>>std::hex;
 while(f>>va>>seed>>base>>ptr[0]>>ptr[1]){
   if(va!=0x15689b8||seed>=32||!seen.emplace(va,seed).second)return 3;
   roots.insert(va);Bytes self{},source{},want{};Controls blocks{},wb{};
   for(auto& x:self)if(!(f>>x)||x>255)return 3;
   for(auto& x:source)if(!(f>>x)||x>255)return 3;
   for(auto& b:blocks)for(auto& x:b)if(!(f>>x)||x>255)return 3;
   for(auto& x:want)if(!(f>>x)||x>255)return 3;
   for(auto& b:wb)for(auto& x:b)if(!(f>>x)||x>255)return 3;
   U out;if(!(f>>out))return 3;
   if(AssignPair(self,source,blocks,ptr,base)!=out||self!=want||blocks!=wb){std::cerr<<"SmartPtr assignment mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots.size()!=1||seen.size()!=32)return 3;
 std::cout<<"models=1 comparisons=32\n";
}
