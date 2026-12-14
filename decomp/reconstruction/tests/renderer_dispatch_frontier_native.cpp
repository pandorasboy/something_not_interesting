#include "gt403/renderer_dispatch_frontier.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RendererDispatchFrontier;
int main(int argc,char** argv){
    if(argc!=4)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-renderer-dispatch-frontier-v1")return 2;
    f>>std::hex;std::map<U,std::set<U>> seen;U va,seed,kind,a,b,c,n;
    auto read=[&](auto& seq){for(auto& x:seq)if(!(f>>x))return false;return true;};
    while(f>>va){
        if(!(f>>seed>>kind>>a>>b>>c)||seed>=32||kind!=std::stoull(argv[3])||!seen[va].insert(seed).second)return 3;
        if(kind<2){
            Bytes initial(64),want(64);if(!read(initial)||!read(want)||!(f>>n)||n>1)return 4;
            std::vector<Event> ev(n);for(auto& e:ev)if(!read(e))return 5;
            auto got=End(kind==0,a,b,c,initial);
            if(got.object!=want||got.events!=ev)return 6;
        }else if(kind==2){
            Bytes initial(16),want(18);if(!read(initial)||!read(want)||Factory(b,c)!=want)return 7;
        }else return 8;
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 9;
    for(const auto& item:seen)if(item.second.size()!=32)return 10;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
