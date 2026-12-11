#include "gt403/clock_state.hpp"
#include <array>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
using namespace gt403::ClockStateModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="gt403-clock-state-v1")return 2;
    constexpr std::array<U,24> roots={0xd948d4,0xd97814,0x10ecb18,0x10dcd24,0x1089b8c,0x1089d64,0x102c1d0,0xd94cac,0x11b8984,0x11b867c,0xd96b1c,0x10d29a8,0xff74e8,0x11146e8,0x1209950,0x11e2c9c,0x1048554,0x10e859c,0xbf4f30,0xbf4f80,0x120129c,0x11cda30,0xd97610,0xa6d470};
    std::array<U,24> seen{};unsigned total=0;
    while(std::getline(f,line)){
        std::istringstream in(line);std::vector<U> v;U n;
        while(in>>std::hex>>n)v.push_back(n);
        if(!in.eof()||v.size()<21||v[2]>=roots.size()||v[0]!=roots[v[2]]||v[1]>=32)return 3;
        const U k=v[2],mask=U(1)<<v[1];if(seen[k]&mask)return 3;seen[k]|=mask;
        const Timing t{v[3],v[4],v[5]!=0};
        const U old=v[6],duration=v[7],count=v[8],divisor=v[9],enabled=v[10],action=v[11],delta=v[12],protocol=v[13],system=v[14];
        const float x=from_bits(v[15]),y=from_bits(v[16]),z=from_bits(v[17]),w=from_bits(v[18]),threshold=from_bits(v[19]);
        std::vector<U> expected;
        switch(k){
            case 0:expected={IsTimeOver(t,old)};break;
            case 1:expected={TimeLastPicketWasSentInMS(t,old)};break;
            case 2:expected={0,BossOnHit(t,duration)};break;
            case 3:expected={0,UpdateEndTime(t,duration)};break;
            case 4:expected={TransformationTime(t,x)};break;
            case 5:expected={0,1,OnJustToggledTransformation(t)};break;
            case 6:{auto p=DoomStaffOnKilled(t,v[15],v[16]);expected={0,0x700100,p.x,p.y,p.tick};break;}
            case 7:expected={0,0,TextOnDisable(t,enabled!=0,old)};break;
            case 8:expected={to_bits(GetAudioTimer(t,old))};break;
            case 9:expected={CanPlayJazzAudioAgain(t,old,threshold)};break;
            case 10:expected={0,enabled,SetPunch(t,enabled!=0)};break;
            case 11:expected={0,enabled,0,0,0,SetShowFindItemArrow(t,duration)};break;
            case 12:case 13:{auto p=LegsOnDeath(t,enabled!=0,{old,duration,count},x,y,z,w);expected={0,p.x,p.y,p.tick};break;}
            case 14:expected={0,BraidedGoldenHairUpdate(t,count,divisor)};break;
            case 15:expected={GetCurrentBranchesFrame(t,old,divisor)};break;
            case 16:expected={0,TorchOfEnlightenmentUpdate(t,enabled!=0,count,divisor,old)};break;
            case 17:expected={ProjectileIsAlive(t,protocol,old)};break;
            case 18:case 19:{auto c=CooldownAt(t,old,k==18?80:333);expected={c.allowed,c.deadline};break;}
            case 20:expected={0,GermanShepherdUpdate(t,action,divisor)};break;
            case 21:{auto s=UpdateShamrocksTicks(t,old,duration,delta);expected={0,s.ticks,s.last};break;}
            case 22:expected={TimeSinceLastPacket(t,old)};break;
            case 23:expected={GetTick(t,system)};break;
        }
        if(std::vector<U>(v.begin()+20,v.end())!=expected){std::cerr<<"mismatch root "<<std::hex<<v[0]<<" seed "<<v[1]<<"\n";return 1;}
        ++total;
    }
    unsigned models=0;for(U m:seen){if(m&&m!=0xffffffffu)return 3;if(m)++models;}
    if(!models||total!=models*32)return 3;
    std::cout<<models<<" independent clock-state models, "<<total<<" native/compiled comparisons\n";
}
