#include "gt403/renderer_state.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>
using namespace gt403::RendererStateModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="gt403-renderer-state-v1")return 2;
    constexpr std::array<U,8> roots={0xff092c,0x101bf0c,0x10700d8,0x11991d0,0x1206090,0x1042eb4,0x10434e4,0x10e4438};
    std::array<U,8> seen{};unsigned total=0;
    while(std::getline(f,line)){
        std::istringstream in(line);std::vector<U> v;U n;
        while(in>>std::hex>>n)v.push_back(n);
        if(!in.eof()||v.size()!=30||v[2]>=roots.size()||v[0]!=roots[v[2]]||v[1]>=32)return 3;
        const U k=v[2],mask=U(1)<<v[1];if(seen[k]&mask)return 3;seen[k]|=mask;
        const Input x{{v[3],v[4],v[5]!=0},v[6],v[7],v[8],v[9],v[10],v[11],v[12],v[13],v[14],v[15],v[16],v[17],v[18],v[19],v[20]};
        Result r{};
        switch(k){
            case 0:r=GenericAvatarUpdateInitialized(x);break;
            case 1:r=CoveredCapeUpdate(x);break;
            case 2:r=PineapplePizzaPaddleUpdate(x);break;
            case 3:r=SuperSantasSackUpdate(x);break;
            case 4:r=MagebladeUpdate(x);break;
            case 5:r=AllYouCanEatBibGetCachedState(x);break;
            case 6:r=AllYouCanEatBibUpdateCached(x);break;
            case 7:r=PveNpcUpdateFresh(x);break;
        }
        if(!std::equal(r.begin(),r.end(),v.begin()+21)){std::cerr<<"mismatch "<<std::hex<<v[0]<<" seed "<<v[1]<<"\n";return 1;}
        ++total;
    }
    unsigned models=0;for(U m:seen){if(m&&m!=0xffffffffu)return 3;if(m)++models;}
    if(!models||total!=models*32)return 3;
    std::cout<<models<<" independent renderer-state models, "<<total<<" native/compiled comparisons\n";
}
