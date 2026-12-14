#include "gt403/deque_pop_front.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::DequePopFront;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-deque-pop-front-v1")return 2;
    f>>std::hex;std::map<U,std::set<U>> seen;U va,seed,destroy,deallocate;unsigned stride,size,lo,hi,ne;
    auto read=[&](auto& seq){for(auto& x:seq)if(!(f>>x))return false;return true;};
    while(f>>va){
        if(!(f>>seed>>stride>>size>>lo>>hi>>destroy>>deallocate)||seed>=32||size>64||hi<=lo||hi>=size||!destroy||!deallocate||!seen[va].insert(seed).second)return 3;
        std::array<U,10> obj{},want{};std::vector<U> map(size),want_map(size);
        if(!read(obj)||!read(map)||!read(want)||!read(want_map)||!(f>>ne)||ne!=2)return 4;
        std::vector<Event> ev(ne);for(auto& e:ev)if(!read(e))return 5;
        auto got=Pop(stride,lo,map,obj);
        if(got.layout!=want||map!=want_map||got.events!=ev){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 6;}
    }
    if(!f.eof()||seen.size()!=std::stoull(argv[2]))return 7;
    for(const auto& item:seen)if(item.second.size()!=32)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
