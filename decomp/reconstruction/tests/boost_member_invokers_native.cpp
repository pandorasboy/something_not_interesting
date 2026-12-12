#include "gt403/boost_member_invokers.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using M=gt403::BoostMemberInvokersModel;
int main(int argc,char** argv) {
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-boost-member-invokers-v1")return 2;
    f>>std::hex;
    std::map<std::uint64_t,std::set<unsigned>> seen;
    auto read=[&](auto& a) {
        for(auto& b:a){unsigned v;if(!(f>>v)||v>255)throw std::runtime_error("byte");b=static_cast<M::Byte>(v);}
    };
    std::uint64_t va=0;std::size_t comparisons=0;
    while(f>>va) {
        unsigned seed,count;std::uint64_t base,arg,target,point,slot;
        if(!(f>>seed>>base>>arg>>target>>point>>slot>>count)||seed>=16||count>2||!seen[va].insert(seed).second)return 3;
        std::array<M::Effect,2> effects{};
        for(unsigned i=0;i<count;++i)if(!(f>>effects[i].offset>>effects[i].width>>effects[i].value))return 4;
        M::State s;read(s.buffer);read(s.object);
        std::uint64_t recv,expectedArg,expectedTarget;std::array<M::Byte,2048> expected{};
        if(!(f>>recv>>expectedArg>>expectedTarget))return 5;
        read(expected);const auto originalBuffer=s.buffer;
        const auto d=M::Invoke(s,base,arg,target,point,slot,effects,count);
        if(d.receiver!=recv||d.argument!=expectedArg||d.target!=expectedTarget||s.object!=expected||s.buffer!=originalBuffer){std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<seed<<"\n";return 6;}
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=std::stoull(argv[2])||seen.empty())return 7;
    for(const auto& item:seen)if(item.second.size()!=16)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<comparisons<<"\n";
}
