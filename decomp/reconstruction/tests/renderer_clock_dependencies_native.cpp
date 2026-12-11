#include "gt403/renderer_clock_dependencies.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RendererClockDependenciesModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-renderer-clock-dependencies-v1")return 2;
    const std::map<U,U> roots={{0x1104644,0},{0x110467c,1},{0x107d784,2},{0x100b960,3},{0xdbe234,4}};
    std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
    while(f>>va>>seed>>kind){
        const auto it=roots.find(va);if(it==roots.end()||kind!=it->second||seed>=32||!seen[va].insert(seed).second)return 3;
        Input x{};Result want{};for(auto& v:x)if(!(f>>v))return 3;for(auto& v:want)if(!(f>>v))return 3;
        if(Evaluate(kind,x)!=want){std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<seed<<"\n";return 1;}
        ++total;
    }
    if(!f.eof()||seen.size()!=roots.size())return 3;
    for(const auto& p:seen)if(p.second.size()!=32)return 3;
    std::cout<<seen.size()<<" independent renderer-clock-dependencies models, "<<total<<" native/compiled comparisons\n";
}
