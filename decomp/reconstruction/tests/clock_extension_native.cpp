#include "gt403/clock_extension.hpp"
#include <array>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
using namespace gt403::ClockExtensionModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="gt403-clock-extension-v1")return 2;
    constexpr std::array<U,3> roots={0xb87268,0x1089b30,0x1089bc4};
    std::array<U,3> seen{};unsigned total=0;
    while(std::getline(f,line)){
        std::istringstream in(line);std::vector<U> v;U n;
        while(in>>std::hex>>n)v.push_back(n);
        if(!in.eof()||v.size()<12||v[2]>=roots.size()||v[0]!=roots[v[2]]||v[1]>=32)return 3;
        const U k=v[2],mask=U(1)<<v[1];if(seen[k]&mask)return 3;seen[k]|=mask;
        const Timing t{v[3],v[4],v[5]!=0};
        std::vector<U> expected;
        if(k==0){auto s=ClientInit(t,from_bits(v[6]),from_bits(v[7]));expected={s.x,s.y,s.tick,s.reset};}
        else{
            if(!v[9]||v[9]>65535||!v[10])return 3;
            if(k==1)expected={IsTransforming(t,from_bits(v[8]),v[9])};
            else expected={to_bits(TransformationTimeNorm(t,from_bits(v[8]),v[9]))};
        }
        if(std::vector<U>(v.begin()+11,v.end())!=expected){std::cerr<<"mismatch root "<<std::hex<<v[0]<<" seed "<<v[1]<<"\n";return 1;}
        ++total;
    }
    unsigned models=0;for(U m:seen){if(m&&m!=0xffffffffu)return 3;if(m)++models;}
    if(!models||total!=models*32)return 3;
    std::cout<<models<<" independent clock-extension models, "<<total<<" native/compiled comparisons\n";
}
