#include "gt403/job_async_constructors.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using M=gt403::JobAsyncConstructorsModel;
int main(int argc,char** argv) {
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-job-async-constructors-v1")return 2;
    f>>std::hex;
    std::map<std::uint64_t,std::set<unsigned>> seen;
    auto read=[&](auto& a) {
        for(auto& b:a){unsigned v;if(!(f>>v)||v>255)throw std::runtime_error("byte");b=static_cast<M::Byte>(v);}
    };
    std::uint64_t va=0;std::size_t comparisons=0;
    while(f>>va) {
        unsigned seed;std::uint64_t jp,mp,desc,time;
        if(!(f>>seed>>jp>>mp>>desc>>time)||seed>=16||!seen[va].insert(seed).second)return 3;
        M::State s,w;read(s.object);read(s.source);read(s.step);for(auto& x:s.control)read(x);
        read(w.object);read(w.source);read(w.step);for(auto& x:w.control)read(x);
        M::Construct(s,jp,mp,desc,time);
        if(s.object!=w.object||s.source!=w.source||s.step!=w.step||s.control!=w.control){std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<seed<<"\n";return 4;}
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=std::stoull(argv[2])||seen.empty())return 5;
    for(const auto& item:seen)if(item.second.size()!=16)return 6;
    std::cout<<"models="<<seen.size()<<" comparisons="<<comparisons<<"\n";
}
