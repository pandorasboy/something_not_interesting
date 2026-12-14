#include "gt403/renderer_can_effects.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RendererCanEffectsModel;
int main(int argc,char** argv){
    if(argc!=3||std::stoull(argv[2])!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-renderer-can-effects-v1")return 2;
    f>>std::hex;std::map<U,std::set<U>> seen;U va,seed,flags0,flags1,visibility,pose,item,root,n;
    const std::set<U> roots{0x1095be8,0x11f54cc,0x11f81c0};
    while(f>>va){
        if(!roots.count(va)||!(f>>seed>>flags0>>flags1>>visibility>>pose>>item>>root>>n)||seed>=32||n>3||!seen[va].insert(seed).second)return 3;
        Tree tree;
        for(U i=0;i<n;++i){U p,key,l,r;if(!(f>>p>>key>>l>>r)||key>0xffffffffu||!tree.emplace(p,Node{static_cast<std::int32_t>(static_cast<std::uint32_t>(key)),l,r}).second)return 4;}
        U wanted;if(!(f>>wanted)||wanted>1)return 5;
        if(CanRender(flags0,flags1,visibility,pose,item,root,tree)!=static_cast<bool>(wanted)){std::cerr<<"result "<<va<<" "<<seed<<"\n";return 6;}
    }
    if(!f.eof()||seen.size()!=roots.size())return 7;
    for(const auto& row:seen)if(row.second.size()!=32)return 8;
    std::cout<<"models=3 comparisons=96\n";
}
