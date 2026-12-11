#include "gt403/scarf_cape.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::ScarfCapeModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-scarf-cape-v1")return 2;
    const std::map<U,unsigned> roots={{0x116b124,0},{0x116b1b0,1},{0x115f1f0,2},{0x115f294,3}};
    std::map<U,std::set<U>> seen;U va,seed;unsigned kind,total=0;f>>std::hex;
    while(f>>va>>seed>>kind){
        if(!roots.count(va)||kind!=roots.at(va)||seed>=32||!seen[va].insert(seed).second)return 3;
        Input x{};
        if(!(f>>x.tick>>x.flags>>x.cached>>x.divisor>>x.frame>>x.alt>>x.second_count>>x.present>>x.tree_hit>>x.ground>>x.action>>x.vx>>x.vy>>x.linked>>x.linkflag>>x.negative_count>>x.positive_count))return 3;
        for(auto& n:x.count)if(!(f>>n)||n>24)return 3;
        for(auto& v:x.source)for(auto& w:v)if(!(f>>w))return 3;
        for(auto& n:x.old_count)if(!(f>>n)||n>24)return 3;
        for(auto& v:x.old)for(auto& w:v)if(!(f>>w))return 3;
        Result want{};
        if(!(f>>want.cached>>want.divisor>>want.frame>>want.alt))return 3;
        for(auto& n:want.count)if(!(f>>n))return 3;
        for(auto& v:want.data)for(auto& w:v)if(!(f>>w))return 3;
        auto a=Evaluate(kind,x);
        if(a.cached!=want.cached||a.divisor!=want.divisor||a.frame!=want.frame||a.alt!=want.alt||a.count!=want.count||a.data!=want.data){std::cerr<<"mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
        ++total;
    }
    if(!f.eof()||seen.size()!=roots.size())return 3;
    for(const auto& p:seen)if(p.second.size()!=32)return 3;
    std::cout<<seen.size()<<" independent scarf-cape models, "<<total<<" native/compiled comparisons\n";
}
