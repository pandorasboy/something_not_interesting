#include "gt403/vulkan_destroy_handles.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::VulkanDestroyHandlesModel;
int main(int argc,char** argv){
 if(argc!=3||std::stoull(argv[2])!=15)return 1;
 std::ifstream f(argv[1]);std::string magic;
 if(!(f>>magic)||magic!="gt403-vulkan-destroy-handles-v1")return 2;
 f>>std::hex;std::map<U,std::set<U>> seen;U v,seed,device,allocator;
 while(f>>v){
  if(!(f>>seed>>device>>allocator)||seed>=32||!seen[v].insert(seed).second)return 3;
  Bytes a{},want{};for(auto p:{&a,&want})for(auto& x:*p)if(!(f>>x)||x>255)return 4;
  U n;if(!(f>>n)||n>1)return 5;
  std::array<U,3> args{};if(n)for(auto& x:args)if(!(f>>x))return 5;
  const auto r=Destroy(a,device,allocator);
  if(r.called!=bool(n)||r.args!=args||a!=want){std::cerr<<"mismatch "<<v<<" "<<seed<<"\n";return 6;}
 }
 if(!f.eof()||seen.size()!=15)return 7;
 for(auto& x:seen)if(x.second.size()!=32)return 8;
 std::cout<<"models=15 comparisons=480\n";
}
