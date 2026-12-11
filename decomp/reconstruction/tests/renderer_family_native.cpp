#include "gt403/renderer_family.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RendererFamilyModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-renderer-family-v1")return 2;
    const std::map<U,U> roots={{0x103ab78,0},{0x1152878,1},{0x11db2e4,2},{0x11fa80c,3},
      {0x1026e4c,4},{0x10272a0,4},{0x102cdd8,5},{0x102dbf4,5},{0x1033280,5},{0x1048d04,5},{0x10fc6b8,5},
      {0x101fa58,6},{0x1017bb0,7},{0x118c414,8},{0x11cc160,8},{0x1020f64,9},{0x1029994,10},
      {0xff7ad4,11},{0x1187748,12},{0x101c6fc,13},{0x11f9d74,14},{0x107dc0c,15},{0x102f494,16},{0x102624c,17}};
    std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
    while(f>>va>>seed>>kind){
        const auto it=roots.find(va);if(it==roots.end()||kind!=it->second||seed>=32||!seen[va].insert(seed).second)return 3;
        Input x{};Result want{};for(auto& v:x)if(!(f>>v))return 3;for(auto& v:want)if(!(f>>v))return 3;
        if(x[3]!=0&&x[3]!=1&&x[3]!=32&&x[3]!=33)return 3;
        if(Evaluate(kind,x)!=want){std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<seed<<"\n";return 1;}
        ++total;
    }
    if(!f.eof()||seen.empty())return 3;
    for(const auto& p:seen)if(p.second.size()!=32)return 3;
    std::cout<<seen.size()<<" independent renderer-family models, "<<total<<" native/compiled comparisons\n";
}
