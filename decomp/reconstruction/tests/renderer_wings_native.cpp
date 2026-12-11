#include "gt403/renderer_wings.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RendererWingsModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-renderer-wings-v1")return 2;
    const std::map<U,U> roots={{0xff8180,0},{0xffb11c,1},{0x110d218,2},{0x103d920,3},{0x110932c,3},{0x1103eb8,4},{0x110a74c,5},{0x109d268,6},{0x11845f8,6},{0x11ee464,6},{0x11a9230,7},{0x11b404c,7},{0x11bad00,8},{0x11ae404,9},{0x101e254,10},{0x101e92c,11},{0x103fa90,12}};
    std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
    while(f>>va>>seed>>kind){
        const auto it=roots.find(va);if(it==roots.end()||kind!=it->second||seed>=32||!seen[va].insert(seed).second)return 3;
        Input x{};Result want{};for(auto& v:x)if(!(f>>v))return 3;for(auto& v:want)if(!(f>>v))return 3;
        if(x[3]!=0&&x[3]!=1&&x[3]!=32&&x[3]!=33)return 3;
        if(Evaluate(va,seed,kind,x)!=want){std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<seed<<"\n";return 1;}
        ++total;
    }
    if(!f.eof()||seen.empty())return 3;
    for(const auto& p:seen)if(p.second.size()!=32)return 3;
    std::cout<<seen.size()<<" independent renderer-wings models, "<<total<<" native/compiled comparisons\n";
}
