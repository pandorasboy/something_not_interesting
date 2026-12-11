#include "gt403/clock_family.hpp"
#include <fstream>
#include <iostream>
#include <sstream>
using namespace gt403::ClockFamilyModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="gt403-clock-family-v1")return 2;
    constexpr std::array<U,10> roots={0xff6c8c,0xff748c,0x1113f74,0x1114688,0x100b8ec,0x10af680,0x10af838,0x10b03c4,0x10b057c,0xbed5a0};
    std::array<U,10> seen{};unsigned total=0;
    while(std::getline(f,line)){
        std::istringstream in(line);std::vector<U> v;U n;
        while(in>>std::hex>>n)v.push_back(n);
        if(!in.eof()||v.size()<26||v[2]>=roots.size()||v[0]!=roots[v[2]]||v[1]>=32||v[8]>8)return 3;
        const U k=v[2],mask=U(1)<<v[1];if(seen[k]&mask)return 3;seen[k]|=mask;
        const Timing t{v[3],v[4],v[5]!=0};std::array<U,16> src{};
        for(unsigned i=0;i<16;++i)src[i]=v[9+i];
        std::vector<U> expected;
        switch(k){
            case 0:expected=RaptorLegsReset(t);break;
            case 1:expected=RaptorLegsOnRespawned(t);break;
            case 2:expected=SpringyLegsReset(t);break;
            case 3:expected=SpringyLegsOnRespawned(t);break;
            case 4:expected=AnimatedHoodResetAllocated(t);break;
            case 5:expected=MasterMagic12432PunchJustEnded(t,src,v[8]);break;
            case 6:expected=MasterMagic12432PunchJustEndedThunk(t,src,v[8]);break;
            case 7:expected=MasterMagic12434PunchJustEnded(t,src,v[8]);break;
            case 8:expected=MasterMagic12434PunchJustEndedThunk(t,src,v[8]);break;
            case 9:expected={TimeGetAsSecondsSinceMidnight(t,v[6],v[7])};break;
        }
        if(std::vector<U>(v.begin()+25,v.end())!=expected){std::cerr<<"mismatch root "<<std::hex<<v[0]<<" seed "<<v[1]<<"\n";return 1;}
        ++total;
    }
    unsigned models=0;for(U m:seen){if(m&&m!=0xffffffffu)return 3;if(m)++models;}
    if(!models||total!=models*32)return 3;
    std::cout<<models<<" independent clock-family models, "<<total<<" native/compiled comparisons\n";
}
