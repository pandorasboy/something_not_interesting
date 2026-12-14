#include "gt403/avatar_front_arm.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::AvatarFrontArmModel;
int main(int argc,char** argv){
    if(argc!=3||std::stoull(argv[2])!=1)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-avatar-front-arm-v1")return 2;
    f>>std::hex;std::set<unsigned> seen;W va,x;unsigned seed,flag,count;
    auto read=[&](auto& a){for(auto& v:a){if(!(f>>x))return false;v=Float(x);}return true;};
    while(f>>va){
        if(va!=0xe2d0fc||!(f>>seed>>flag>>x)||seed>=32||flag>1||!seen.insert(seed).second)return 3;
        float angle=Float(x);Pair base,offset,scale;std::array<float,6> literal;
        if(!read(base)||!read(offset)||!read(scale)||!read(literal))return 4;
        std::array<W,2> expected;
        if(!(f>>expected[0]>>expected[1]>>count)||count!=4)return 5;
        std::array<Event,4> calls;
        for(auto& e:calls)for(auto& v:e)if(!(f>>v))return 6;
        try{
            auto got=Calculate(flag,angle,base,offset,scale,literal,calls);
            if(Bits(got[0])!=expected[0]||Bits(got[1])!=expected[1]){std::cerr<<"result "<<va<<" "<<seed<<"\n";return 7;}
        }catch(const std::exception& e){std::cerr<<va<<" "<<seed<<" "<<e.what()<<"\n";return 8;}
    }
    if(!f.eof()||seen.size()!=32)return 9;
    std::cout<<"models=1 comparisons=32\n";
}
