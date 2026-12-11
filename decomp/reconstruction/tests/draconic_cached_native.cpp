#include "gt403/draconic_cached.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::DraconicCachedModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-draconic-cached-v1")return 2;
    const std::map<U,U> roots={{0x1057980,0},{0x1056fd4,1}};
    std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
    while(f>>va>>seed>>kind){
        if(!roots.count(va)||kind!=roots.at(va)||seed>=32||!seen[va].insert(seed).second)return 3;
        Input x{};Result want{};for(auto& v:x)if(!(f>>v))return 3;for(auto& v:want)if(!(f>>v))return 3;
        if(Evaluate(kind,x)!=want){std::cerr<<"mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
        ++total;
    }
    if(!f.eof()||seen.size()!=roots.size())return 3;
    for(const auto& p:seen)if(p.second.size()!=32)return 3;
    std::cout<<seen.size()<<" independent draconic-cached models, "<<total<<" native/compiled comparisons\n";
}
