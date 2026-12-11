#include "gt403/mechanical_dove.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::MechanicalDoveModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-mechanical-dove-v1")return 2;
    std::set<U> seen;U va,seed,kind;f>>std::hex;
    while(f>>va>>seed>>kind){
        if(va!=0x11da328||kind||seed>=32||!seen.insert(seed).second)return 3;
        Input x{};Result want{};for(auto& v:x)if(!(f>>v))return 3;for(auto& v:want)if(!(f>>v))return 3;
        auto got=UpdateConditional(x);
        if(got!=want){std::cerr<<"mismatch "<<std::hex<<va<<" "<<seed;for(unsigned i=0;i<got.size();++i)if(got[i]!=want[i])std::cerr<<" ["<<i<<"] "<<got[i]<<"!="<<want[i];std::cerr<<"\n";return 1;}
    }
    if(!f.eof()||seen.size()!=32)return 3;
    std::cout<<"1 independent mechanical-dove models, "<<seen.size()<<" conditional native/compiled comparisons\n";
}
