#include "gt403/game_respawn.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>
using namespace gt403::GameRespawnModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="gt403-game-respawn-v1")return 2;
    constexpr std::array<U,5> roots={0xe26324,0xe27974,0xb58ed0,0xdd6d18,0xd987dc};
    std::array<U,5> seen{};unsigned total=0;
    while(std::getline(f,line)){
        std::istringstream in(line);std::vector<U> v;U n;
        while(in>>std::hex>>n)v.push_back(n);
        if(!in.eof()||v.size()<5||v[2]>=roots.size()||v[0]!=roots[v[2]]||v[1]>=32)return 3;
        const U k=v[2],mask=U(1)<<v[1];if(seen[k]&mask)return 3;seen[k]|=mask;
        std::vector<U> r;unsigned off=0;
        if(k<=1){
            off=27;if(v.size()!=off+20)return 3;Respawn x{};
            std::copy_n(v.begin()+7,20,x.begin());
            auto y=k==0?RespawnWithoutParticles(v[4],v[5],v[6],x):OnGotNonDeathPacket(v[3],v[4],v[5],v[6],x);
            r.assign(y.begin(),y.end());
        }else if(k<=3){off=5;if(v.size()!=6)return 3;r={k==2?GetCachedCustomizedPunchInfo():CustomizedPunchDisappearWeapon(v[4])};}
        else{off=9;if(v.size()!=11)return 3;auto y=CanMessageT4({v[3],v[4],v[5]!=0},v[6],from_bits(v[7]),from_bits(v[8]));r.assign(y.begin(),y.end());}
        if(std::vector<U>(v.begin()+off,v.end())!=r){std::cerr<<"mismatch "<<std::hex<<v[0]<<" seed "<<v[1]<<"\n";return 1;}
        ++total;
    }
    unsigned models=0;for(U m:seen){if(m&&m!=0xffffffffu)return 3;if(m)++models;}
    if(!models||total!=models*32)return 3;
    std::cout<<models<<" independent game-respawn models, "<<total<<" native/compiled comparisons\n";
}
