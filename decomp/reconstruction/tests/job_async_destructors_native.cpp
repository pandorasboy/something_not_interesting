#include "gt403/job_async_destructors.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using M=gt403::JobAsyncDestructorsModel;
int main(int argc,char** argv) {
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-job-async-destructors-v1")return 2;
    f>>std::hex;
    std::map<std::uint64_t,std::set<unsigned>> seen;
    auto read=[&](auto& a) {
        for(auto& b:a){unsigned v;if(!(f>>v)||v>255)throw std::runtime_error("byte");b=static_cast<M::Byte>(v);}
    };
    std::uint64_t va=0;std::size_t comparisons=0;
    while(f>>va) {
        unsigned seed,kind;std::uint64_t ap,rp;
        if(!(f>>seed>>kind>>ap>>rp)||seed>=16||!seen[va].insert(seed).second)return 3;
        M::State s,w;read(s.object);for(auto& x:s.impl)read(x);for(auto& x:s.control)read(x);
        read(w.object);for(auto& x:w.impl)read(x);for(auto& x:w.control)read(x);
        M::Destroy(s,kind,ap,rp);
        if(s.object!=w.object||s.impl!=w.impl||s.control!=w.control){std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<seed<<"\n";return 4;}
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=std::stoull(argv[2])||seen.empty())return 5;
    for(const auto& item:seen)if(item.second.size()!=16)return 6;
    std::cout<<"models="<<seen.size()<<" comparisons="<<comparisons<<"\n";
}
