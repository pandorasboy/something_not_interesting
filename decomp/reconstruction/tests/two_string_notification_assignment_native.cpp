#include "gt403/two_string_notification_assignment.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::TwoStringNotificationAssignmentModel;
int main(int argc,char** argv){
 if(argc!=3||std::stoull(argv[2])!=6)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-two-string-notification-assignment-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,base;std::array<U,2> ptr{};f>>std::hex;
 while(f>>va>>seed>>base>>ptr[0]>>ptr[1]){
   if((va!=0x16999d0&&va!=0x1699a38&&va!=0x169b63c&&va!=0x169b6a4&&va!=0x169c6dc&&va!=0x169c744)||seed>=32||!seen.emplace(va,seed).second)return 3;
   roots.insert(va);EventBytes self{},source{},want{};Controls blocks{},wb{};
   for(auto& x:self){U t;if(!(f>>t)||t>255)return 3;x=static_cast<std::uint8_t>(t); }
   for(auto& x:source){U t;if(!(f>>t)||t>255)return 3;x=static_cast<std::uint8_t>(t); }
   for(auto& b:blocks)for(auto& x:b)if(!(f>>x)||x>255)return 3;
   for(auto& x:want){U t;if(!(f>>t)||t>255)return 3;x=static_cast<std::uint8_t>(t); }
   for(auto& b:wb)for(auto& x:b)if(!(f>>x)||x>255)return 3;
   U out;if(!(f>>out))return 3;
   if(AssignEvent(self,source,blocks,ptr,base,(va==0x16999d0||va==0x169b63c||va==0x169c6dc))!=out||self!=want||blocks!=wb){std::cerr<<"SmartPtr assignment mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots.size()!=6||seen.size()!=192)return 3;
 std::cout<<"models=6 comparisons=192\n";
}
