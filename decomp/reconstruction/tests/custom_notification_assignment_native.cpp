#include "gt403/custom_notification_assignment.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::CustomNotificationAssignmentModel;
int main(int argc,char** argv){
 if(argc!=3||std::stoull(argv[2])!=5)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-custom-notification-assignment-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,base,kind;std::array<U,2> ptr{};f>>std::hex;
 while(f>>va>>seed>>base>>kind>>ptr[0]>>ptr[1]){
   if((va!=0x169bf18&&va!=0x169be60&&va!=0x152d594&&va!=0x152dd18&&va!=0x153090c)||kind!=(va==0x169be60?0U:va==0x169bf18?1U:2U)||seed>=32||!seen.emplace(va,seed).second)return 3;
   roots.insert(va);EventBytes self{},source{},want{};Controls blocks{},wb{};
   for(auto& x:self){U t;if(!(f>>t)||t>255)return 3;x=static_cast<std::uint8_t>(t); }
   for(auto& x:source){U t;if(!(f>>t)||t>255)return 3;x=static_cast<std::uint8_t>(t); }
   for(auto& b:blocks)for(auto& x:b)if(!(f>>x)||x>255)return 3;
   for(auto& x:want){U t;if(!(f>>t)||t>255)return 3;x=static_cast<std::uint8_t>(t); }
   for(auto& b:wb)for(auto& x:b)if(!(f>>x)||x>255)return 3;
   U out;if(!(f>>out))return 3;
   if(AssignEvent(self,source,blocks,ptr,base,kind)!=out||self!=want||blocks!=wb){std::cerr<<"SmartPtr assignment mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots.size()!=5||seen.size()!=160)return 3;
 std::cout<<"models=5 comparisons=160\n";
}
