#include "gt403/render_timing.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RenderTimingModel;
int main(int argc,char** argv){
    if(argc!=4)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-render-timing-v1")return 2;
    f>>std::hex;std::map<std::uint64_t,std::set<U>> seen;std::uint64_t va;U seed,kind;
    while(f>>va){
        if(!(f>>seed>>kind)||seed>=32||kind!=std::stoul(argv[3])||!seen[va].insert(seed).second)return 3;
        Result got{},want{};
        if(kind==0){U x,y,ox,oy,s,d;if(!(f>>x>>y>>ox>>oy>>s>>d))return 4;got=Scale(x,ox,oy,s,d);}
        else if(kind==1){U p,i,a,o,t,fl,tm,t0,t1;if(!(f>>p>>i>>a>>o>>t>>fl>>tm>>t0>>t1)||p>1||i>1||a>1||tm>1)return 4;got=Glow(p,i,a,o,t,fl,tm,t0,t1);}
        else return 5;
        for(auto& x:want)if(!(f>>x))return 6;
        if(got!=want){std::cerr<<std::hex<<va<<" seed "<<seed<<"\n";return 7;}
    }
    if(!f.eof()||seen.size()!=std::stoull(argv[2]))return 8;
    for(const auto& item:seen)if(item.second.size()!=32)return 9;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
