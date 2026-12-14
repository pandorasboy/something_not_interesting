#include "gt403/pointer_range_destroy.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::PointerRangeDestroyModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-pointer-range-destroy-v1")return 2;
    f>>std::hex;std::map<U,std::set<U>> seen;U va,seed,stride,first,n,allocator,target,count;
    while(f>>va){
        if(!(f>>seed>>stride>>first>>n>>allocator>>target>>count)||seed>=32||n>64||n!=count||!seen[va].insert(seed).second)return 3;
        auto got=Destroy(stride,first,n,allocator,target);
        for(const auto& e:got){Event want{};for(auto& x:want)if(!(f>>x))return 4;if(e!=want)return 5;}
    }
    if(!f.eof()||seen.size()!=std::stoull(argv[2]))return 6;
    for(const auto& item:seen)if(item.second.size()!=32)return 7;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
