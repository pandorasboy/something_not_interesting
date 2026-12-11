#include "gt403/game_state.hpp"
#include <array>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
using namespace gt403::GameStateModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="gt403-game-state-v1")return 2;
    constexpr std::array<U,8> roots={0xe254ac,0xdf66a0,0xdf665c,0xdb81f0,0xdced30,0xe2de30,0xdba48c,0xdc7d54};
    std::array<U,8> seen{};unsigned total=0;
    while(std::getline(f,line)){
        std::istringstream in(line);std::vector<U> v;U n;
        while(in>>std::hex>>n)v.push_back(n);
        if(!in.eof()||v.size()<21||v[2]>=roots.size()||v[0]!=roots[v[2]]||v[1]>=32)return 3;
        const U k=v[2],mask=U(1)<<v[1];
        if(seen[k]&mask)return 3;
        seen[k]|=mask;
        const Timing t{v[3],v[4],v[5]!=0};
        const U duration=v[6],old=v[7],color=v[8],item=v[9],limit=v[10],count=v[11],divisor=v[12],dance=v[13];
        std::vector<U> expected;
        switch(k){
            case 0:{auto r=SetColorOverride(t,duration,color);expected={0,r.expires,r.color};break;}
            case 1:expected={0,ResetStopDancingTimer(t,duration)};break;
            case 2:{auto r=StopDancingIfTimerIsUp(t,{old,dance});expected={0,r.expires,r.action};break;}
            case 3:{auto r=CanPlayAudioAgain(t,old);expected={r.allowed,r.deadline};break;}
            case 4:if(!count)return 3;expected={GetBurritoBronchoChairFrame(t,count,divisor)};break;
            case 5:expected={IsNoArmByBCape(t,item,old,limit)};break;
            case 6:expected={to_bits(GetDistanceFromWorldPos(from_bits(v[14]),from_bits(v[15]),from_bits(v[16]),from_bits(v[17])))};break;
            case 7:if(v[18]>=3)return 3;expected={ItemGoesInFront(v[19])};break;
        }
        const std::vector<U> actual(v.begin()+20,v.end());
        if(actual!=expected){std::cerr<<"mismatch root "<<std::hex<<v[0]<<" seed "<<v[1]<<"\n";return 1;}
        ++total;
    }
    unsigned models=0;
    for(U m:seen){if(m&&m!=0xffffffffu)return 3;if(m)++models;}
    if(!models||total!=models*32)return 3;
    std::cout<<models<<" independent game-state models, "<<total<<" native/compiled comparisons\n";
}
