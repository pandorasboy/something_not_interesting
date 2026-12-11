#include "gt403/renderer_cached_state.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RendererCachedStateModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-renderer-cached-state-v1")return 2;
    const std::map<U,U> roots={{0x11e6a10,0},{0x114cad8,1},{0x104a988,2},{0x1113bac,3},{0x104a070,4},{0x11131ec,5}};
    std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
    while(f>>va>>seed>>kind){
        const auto it=roots.find(va);if(it==roots.end()||kind!=it->second||seed>=32||!seen[va].insert(seed).second)return 3;
        Input x{};Result want{};for(auto& v:x)if(!(f>>v))return 3;for(auto& v:want)if(!(f>>v))return 3;
        if(x[3]!=0&&x[3]!=1&&x[3]!=32&&x[3]!=33)return 3;
        if(Evaluate(kind,x)!=want){std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<seed<<"\n";return 1;}
        ++total;
    }
    if(!f.eof()||seen.size()!=roots.size())return 3;
    for(const auto& p:seen)if(p.second.size()!=32)return 3;
    std::cout<<seen.size()<<" independent renderer cached-state models, "<<total<<" native/compiled comparisons\n";
}
