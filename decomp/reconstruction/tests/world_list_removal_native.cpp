#include "gt403/world_list_removal.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::WorldListRemovalModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-world-list-removal-v1")return 2;
    const std::map<U,U> roots={{0xb83be4,0},{0xb84368,1},{0xb84410,1},{0xb844b8,1},{0xb84560,1},{0xb84608,1},{0xb846b0,1},{0xb84758,1},{0xb84904,1},{0xb849b0,1},{0xb8573c,0},{0xb857cc,0},{0xb8585c,0}};
    std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
    while(f>>va>>seed>>kind){
        auto it=roots.find(va);if(it==roots.end()||kind!=it->second||seed>=32||!seen[va].insert(seed).second)return 3;
        Input x{};Result want{};
        if(!(f>>x.sentinel>>x.target>>x.all>>x.count)||x.all!=kind)return 3;
        for(auto& p:x.addresses)if(!(f>>p))return 3;
        for(auto& p:x.head)if(!(f>>p))return 3;
        for(auto& n:x.nodes)for(auto& p:n)if(!(f>>p))return 3;
        for(auto& p:want.head)if(!(f>>p))return 3;
        for(auto& n:want.nodes)for(auto& p:n)if(!(f>>p))return 3;
        if(!(f>>want.count))return 3;
        for(auto& p:want.freed)if(!(f>>p))return 3;
        const auto got=Remove(x);
        if(got.head!=want.head||got.nodes!=want.nodes||got.count!=want.count||got.freed!=want.freed){std::cerr<<"mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
        ++total;
    }
    if(!f.eof()||seen.size()!=roots.size())return 3;
    for(const auto& p:seen)if(p.second.size()!=32)return 3;
    std::cout<<seen.size()<<" independent world-list-removal models, "<<total<<" conditional native/compiled comparisons\n";
}
