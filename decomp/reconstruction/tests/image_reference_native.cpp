#include "gt403/image_reference.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::ImageReferenceModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-image-reference-v1")return 2;
    f>>std::hex;
    std::uint64_t va,seed,mode,bias,target,width,vector,value,result;
    std::map<std::uint64_t,std::set<std::uint64_t>> seen;
    std::size_t total=0;
    while(f>>va>>seed>>mode>>bias>>target>>width>>vector>>value>>result){
        if(seed>=4||mode>3||vector>1||!seen[va].insert(seed).second||
           bias!=0x40000000ULL+((seed&1)<<32))return 2;
        if(mode<2&&(width!=64||vector||value))return 2;
        if(vector&&width!=32&&width!=64)return 2;
        auto actual=mode<2?address(bias,target):scalar(value,width);
        if(actual!=result){std::cerr<<"image reference mismatch "<<std::hex<<va<<" seed "<<seed<<'\n';return 1;}
        ++total;
    }
    if(!f.eof()||seen.empty())return 2;
    for(auto& p:seen)if(p.second.size()!=4)return 2;
    std::cout<<total<<" independent native/compiled image reference cases passed\n";
}
