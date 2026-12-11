#include "gt403/renderer_virtual.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RendererVirtualModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-renderer-virtual-v1")return 2;
    const std::map<U,U> roots={{0x10df3bc,0},{0x1106d5c,1},{0x1161678,2},{0x1106858,3},{0x113bed4,4},{0x1106d04,5},{0x113be70,6}};
    std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
    while(f>>va>>seed>>kind){
        const auto it=roots.find(va);if(it==roots.end()||kind!=it->second||seed>=32||!seen[va].insert(seed).second)return 3;
        Input x{};Bytes b{},want_b{};Result want{};
        for(auto& v:x)if(!(f>>v))return 3;
        for(auto& v:b)if(!(f>>v)||v>255)return 3;
        for(auto& v:want)if(!(f>>v))return 3;
        for(auto& v:want_b)if(!(f>>v)||v>255)return 3;
        if(Evaluate(kind,x,b)!=want||b!=want_b){std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<seed<<"\n";return 1;}
        ++total;
    }
    if(!f.eof()||seen.size()!=roots.size())return 3;
    for(const auto& p:seen)if(p.second.size()!=32)return 3;
    std::cout<<seen.size()<<" independent renderer-virtual models, "<<total<<" native/compiled comparisons\n";
}
