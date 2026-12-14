#include "gt403/deque_map_capacity.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::DequeMapCapacity;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-deque-front-capacity-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va;unsigned seed,kind,stride,size,lo,hi,n,front,ne;
    auto read=[&](auto& seq){for(auto& x:seq)if(!(f>>x))return false;return true;};
    while(f>>va){
        if(!(f>>seed>>kind>>stride>>size>>lo>>hi>>n>>front)||seed>=32||kind!=0||size>64||front!=1||
           !seen[va].insert(seed).second)return 3;
        std::array<U,10> obj{},want{};
        std::vector<U> oldmap(size),fresh(64),want_old(size),want_fresh(64);
        if(!read(obj)||!read(oldmap)||!read(fresh)||!read(want)||!read(want_old)||!read(want_fresh)||!(f>>ne)||ne>3)return 4;
        std::vector<Event> events(ne);for(auto& e:events)if(!read(e))return 5;
        auto got=n<=lo?Result{obj,oldmap,fresh,{}}:Recenter(true,stride,lo,hi,n,true,obj,oldmap,fresh,0xa00100);
        if(got.layout!=want||got.oldmap!=want_old||got.fresh!=want_fresh||got.events!=events){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 6;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 7;
    for(const auto& item:seen)if(item.second.size()!=32)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
