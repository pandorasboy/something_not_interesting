#include "gt403/fpsr_effect.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::FpsrEffectModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-fpsr-effect-v1")return 2;
    std::set<U> seen;U va,seed;unsigned total=0;f>>std::hex;
    while(f>>va>>seed){
        if(va!=0x17dfc6c||seed>=256||!seen.insert(seed).second)return 3;
        std::array<W,3> c{};for(auto& v:c)if(!(f>>v))return 3;
        std::array<U,100> input{},want{};for(auto& v:input)if(!(f>>v))return 3;for(auto& v:want)if(!(f>>v))return 3;
        const auto actual=words(HandleExceptions(from_words(input),c));
        if(actual!=want){for(unsigned i=0;i<actual.size();++i)if(actual[i]!=want[i])std::cerr<<"mismatch "<<std::hex<<seed<<" field "<<i<<" got "<<actual[i]<<" expected "<<want[i]<<"\n";return 1;}
        ++total;
    }
    if(!f.eof()||seen.size()!=256)return 3;
    std::cout<<"1 independent FPSR machine-effect lift, "<<total<<" full-state native/compiled comparisons\n";
}
