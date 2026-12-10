#include "gt403/primitive_models.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::PrimitiveModel;
int main(int argc,char**argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-primitives-v1")return 2;
    f>>std::hex;
    std::uint64_t va,seed,kind,width,count,sign,result,stored,trace;
    Lanes a{},b{};
    std::map<std::uint64_t,std::set<std::uint64_t>> seen;
    std::size_t total=0;
    while(f>>va>>seed>>kind>>width>>count>>sign){
        for(auto& x:a)if(!(f>>x))return 2;
        for(auto& x:b)if(!(f>>x))return 2;
        if(!(f>>result>>stored>>trace)||seed>=16||!seen[va].insert(seed).second||!trace||trace>128)return 2;
        if(kind==0){
            if(dot(a,b,width,count,sign)!=result||stored)return 1;
        }else if(kind==1){
            if(width!=64||count!=1||sign)return 2;
            std::atomic<std::uint64_t> word{a[0]};
            if(exchange(word,b[0])!=result||word.load()!=stored)return 1;
        }else return 2;
        ++total;
    }
    if(!f.eof()||seen.empty())return 2;
    for(auto& p:seen)if(p.second.size()!=16)return 2;
    std::cout<<total<<" independent native/compiled primitive cases passed\n";
}
