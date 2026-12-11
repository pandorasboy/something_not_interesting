#include "gt403/renderer_extended.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>
using namespace gt403::RendererExtendedModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="gt403-renderer-extended-v1")return 2;
    constexpr std::array<U,5> roots={0x102c00c,0x102bfb4,0x106c2f0,0x11df11c,0x120d514};
    std::array<U,5> seen{};unsigned total=0;
    while(std::getline(f,line)){
        std::istringstream in(line);std::vector<U> v;U n;
        while(in>>std::hex>>n)v.push_back(n);
        if(!in.eof()||v.size()!=50||v[2]>=roots.size()||v[0]!=roots[v[2]]||v[1]>=32||v[23]<1||v[23]>8)return 3;
        const U k=v[2],mask=U(1)<<v[1];if(seen[k]&mask)return 3;seen[k]|=mask;
        Input x{{v[3],v[4],v[5]!=0},v[6],v[7],v[8],v[9],v[10],v[11],v[12],v[13],v[14],v[15],v[16],v[17],v[18],v[19],v[20],v[21],v[22],v[23],{}};
        std::copy(v.begin()+24,v.begin()+40,x.words.begin());Result r{};
        switch(k){
            case 0:r=DoomStaffCheckPositionReset(x);break;
            case 1:r=DoomStaffUpdateInitialized(x);break;
            case 2:r=SombreroAssaultGetFrame(x);break;
            case 3:r=FishTankHeadUpdate(x);break;
            case 4:r=GatotkacaGauntletsUpdateAction4(x);break;
        }
        if(!std::equal(r.begin(),r.end(),v.begin()+40)){std::cerr<<"mismatch "<<std::hex<<v[0]<<" seed "<<v[1]<<"\n";return 1;}
        ++total;
    }
    unsigned models=0;for(U m:seen){if(m&&m!=0xffffffffu)return 3;if(m)++models;}
    if(!models||total!=models*32)return 3;
    std::cout<<models<<" independent renderer-extended models, "<<total<<" native/compiled comparisons\n";
}
