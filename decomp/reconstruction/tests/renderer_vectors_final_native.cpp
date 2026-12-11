#include "gt403/renderer_vectors_final.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RendererVectorsFinalModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-renderer-vectors-final-v1")return 2;
    const std::map<U,U> roots={{0x110f624,0},{0x110f67c,1},{0x11a7388,2},{0xb2cf54,3},{0xd306d0,4}};
    std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
    while(f>>va>>seed>>kind){
        if(!roots.count(va)||kind!=roots.at(va)||seed>=32||!seen[va].insert(seed).second)return 3;
        Input x{};Frames d{},a{},b{},c{},want_d{};Result want{};
        for(auto& v:x)if(!(f>>v))return 3;
        for(auto* p:{&d,&a,&b,&c})for(auto& v:*p)if(!(f>>v))return 3;
        for(auto& v:want)if(!(f>>v))return 3;
        for(auto& v:want_d)if(!(f>>v))return 3;
        if(Evaluate(kind,x,d,a,b,c)!=want||d!=want_d){std::cerr<<"mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
        ++total;
    }
    if(!f.eof()||seen.size()!=roots.size())return 3;
    for(auto& p:seen)if(p.second.size()!=32)return 3;
    std::cout<<seen.size()<<" independent renderer-vectors-final models, "<<total<<" native/compiled comparisons\n";
}
