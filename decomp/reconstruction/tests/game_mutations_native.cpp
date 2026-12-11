#include "gt403/game_mutations.hpp"
#include <array>
#include <fstream>
#include <iostream>
#include <sstream>
using namespace gt403::GameMutationModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="gt403-game-mutations-v1")return 2;
    constexpr std::array<U,5> roots={0xd98190,0xdba1bc,0xdba01c,0x10e29a8,0xe2d86c};
    std::array<U,5> seen{};unsigned total=0;
    while(std::getline(f,line)){
        std::istringstream in(line);std::vector<U> v;U n;
        while(in>>std::hex>>n)v.push_back(n);
        if(!in.eof()||v.size()<15||v[2]>=roots.size()||v[0]!=roots[v[2]]||v[1]>=32)return 3;
        const U k=v[2],mask=U(1)<<v[1];if(seen[k]&mask)return 3;seen[k]|=mask;
        std::vector<U> r;
        switch(k){
            case 0:r={SetDeleteFlagEmptyParticles()};break;
            case 1:if(v[3]>8)return 3;r={SetClothingItemNoTransmutation(v[4])};break;
            case 2:if(!v[5])return 3;r=SetNonzeroDisguise(v[5],v[6]);break;
            case 3:if(v[7]&&v[8]&&!v[9]&&from_bits(v[10])+from_bits(v[11])>3.f)return 3;
                r=CheckTurnOnDanceMasterWithoutNewTransition(v[7]!=0,v[9],from_bits(v[10]),from_bits(v[11]));break;
            case 4:if(!v[12]&&v[13]==0x1d9e)return 3;r={CheckRoboticWingsInactive(v[13])};break;
        }
        if(std::vector<U>(v.begin()+14,v.end())!=r){std::cerr<<"mismatch "<<std::hex<<v[0]<<" seed "<<v[1]<<"\n";return 1;}
        ++total;
    }
    unsigned models=0;for(U m:seen){if(m&&m!=0xffffffffu)return 3;if(m)++models;}
    if(!models||total!=models*32)return 3;
    std::cout<<models<<" independent game-mutations models, "<<total<<" native/compiled comparisons\n";
}
