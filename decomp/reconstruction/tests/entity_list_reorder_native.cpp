#include "gt403/entity_list_reorder.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::EntityListReorderModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-entity-list-reorder-v1")return 2;
    const std::map<U,U> roots={{0xa149d4,0},{0xa14a84,1},{0xa15148,2},{0xa15204,3},{0xa12bc4,4}};
    std::map<U,std::set<U>> seen;U va,seed,kind;unsigned total=0;f>>std::hex;
    while(f>>va>>seed>>kind){
        auto it=roots.find(va);if(it==roots.end()||kind!=it->second||seed>=32||!seen[va].insert(seed).second)return 3;
        Input x{};Result want{};
        if(!(f>>x.sentinel>>x.target>>x.kind>>x.count)||x.kind!=kind)return 3;
        for(auto& p:x.addresses)if(!(f>>p))return 3;
        for(auto& p:x.head)if(!(f>>p))return 3;
        for(auto& n:x.nodes)for(auto& p:n)if(!(f>>p))return 3;
        for(auto& p:want.head)if(!(f>>p))return 3;
        for(auto& n:want.nodes)for(auto& p:n)if(!(f>>p))return 3;
        if(!(f>>want.freed>>want.allocated>>want.removed))return 3;
        const auto got=Evaluate(x);
        if(got.head!=want.head||got.nodes!=want.nodes||got.freed!=want.freed||got.allocated!=want.allocated||got.removed!=want.removed){std::cerr<<"mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
        ++total;
    }
    if(!f.eof()||seen.size()!=roots.size())return 3;
    for(const auto& p:seen)if(p.second.size()!=32)return 3;
    std::cout<<seen.size()<<" independent entity-list-reorder models, "<<total<<" conditional native/compiled comparisons\n";
}
