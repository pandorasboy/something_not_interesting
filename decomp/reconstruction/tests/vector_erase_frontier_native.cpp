#include "gt403/vector_erase_frontier.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::VectorEraseFrontierModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-vector-erase-frontier-v1")return 2;
    f>>std::hex;std::map<U,std::set<U>> seen;U va,seed,single,stride,start,cap,used,first,last,assign,destroy,ret,n;
    auto read=[&](auto& seq){for(auto& x:seq)if(!(f>>x))return false;return true;};
    while(f>>va){
        if(!(f>>seed>>single>>stride>>start>>cap>>used>>first>>last>>assign>>destroy)||seed>=32||single>1||!stride||stride>512||cap>64||!seen[va].insert(seed).second)return 3;
        Bytes obj(32),payload(cap*stride),want_obj(32),want_payload(cap*stride);
        if(!read(obj)||!read(payload)||!(f>>ret)||!read(want_obj)||!read(want_payload)||!(f>>n))return 4;
        auto got=Erase(single,stride,start,cap,used,first,last,assign,destroy,obj,payload);
        if(got.returned!=ret||got.object!=want_obj||got.payload!=want_payload||got.events.size()!=n)return 5;
        for(const auto& e:got.events){Event expected{};if(!read(expected)||expected!=e)return 6;}
    }
    if(!f.eof()||seen.size()!=std::stoull(argv[2]))return 7;
    for(const auto& item:seen)if(item.second.size()!=32)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
