#include "gt403/short_fp.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::ShortFpModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-short-fp-v1")return 2;
    const std::map<U,U> roots={{0x1406b54,0},{0x176d950,1}};
    std::map<U,std::set<U>> seen;U va,seed,kind,input,want;
    unsigned total=0;f>>std::hex;
    while(f>>va>>seed>>kind>>input){
        const auto it=roots.find(va);if(it==roots.end()||kind!=it->second||seed>=64||!seen[va].insert(seed).second)return 3;
        std::array<W,9> c{};for(auto& v:c)if(!(f>>v))return 3;
        if(!(f>>want))return 3;
        const W actual=kind==0?ClockSteadyGetSecondsFromMilli(input,c[0]):BxLog(static_cast<W>(input),c);
        if(actual!=want){std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<seed<<" got "<<actual<<" expected "<<want<<"\n";return 1;}
        ++total;
    }
    if(!f.eof()||seen.size()!=roots.size())return 3;
    for(const auto& p:seen)if(p.second.size()!=64)return 3;
    std::cout<<seen.size()<<" independent short FP models, "<<total<<" native/compiled comparisons\n";
}
