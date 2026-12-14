#include "gt403/deque_node_lifecycle.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::DequeNodeLifecycle;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-deque-node-lifecycle-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,n;unsigned seed,kind,stride,size,lo,hi,present,ne;
    auto read=[&](auto& seq){for(auto& x:seq)if(!(f>>x))return false;return true;};
    while(f>>va){
        if(!(f>>seed>>kind>>stride>>size>>lo>>hi>>n>>present)||seed>=32||kind>4||size!=12||present>1||
           !seen[va].insert(seed).second)return 3;
        std::array<U,10> obj{},want{};
        std::vector<U> map(size),fresh(size),want_map(size);
        U result;
        if(!read(obj)||!read(map)||!read(fresh)||!(f>>result)||!read(want)||!read(want_map)||!(f>>ne)||ne>13)return 4;
        std::vector<Event> events(ne);for(auto& e:events)if(!read(e))return 5;
        auto got=Apply(kind,stride,lo,hi,n,present!=0,obj,map,fresh);
        if(got.result!=result||got.layout!=want||got.map!=want_map||got.events!=events){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 6;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 7;
    for(const auto& item:seen)if(item.second.size()!=32)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
