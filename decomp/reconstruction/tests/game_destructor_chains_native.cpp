#include "gt403/game_destructor_chains.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using M=gt403::GameDestructorChainsModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-game-destructor-chains-v1")return 2;
    f>>std::hex;std::map<std::uint64_t,std::set<unsigned>> seen;
    auto read=[&](auto& a){for(auto& b:a){unsigned v;if(!(f>>v)||v>255)throw std::runtime_error("byte");b=static_cast<M::Byte>(v);}};
    std::uint64_t va=0;std::size_t comparisons=0;
    while(f>>va){
        unsigned seed,kind,n;std::uint64_t base,point,sound,ctrl,root;
        if(!(f>>seed>>kind>>base>>point>>sound>>ctrl>>root>>n)||seed>=16||n>3||!seen[va].insert(seed).second)return 3;
        M::Tree tree;
        for(unsigned i=0;i<n;++i){std::uint64_t p,l,r;if(!(f>>p>>l>>r)||!tree.emplace(p,std::array<std::uint64_t,2>{l,r}).second)return 4;}
        M::State s,w;read(s.object);read(s.control);read(w.object);read(w.control);
        unsigned count;if(!(f>>count)||count>6)return 5;
        std::vector<std::uint64_t> free(count);for(auto& p:free)if(!(f>>p))return 6;
        const auto actual=M::Destroy(s,kind,base,point,sound,ctrl,root,tree);
        if(s.object!=w.object||s.control!=w.control||actual!=free){std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<seed<<"\n";return 7;}
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=std::stoull(argv[2])||seen.empty())return 8;
    for(const auto& item:seen)if(item.second.size()!=16)return 9;
    std::cout<<"models="<<seen.size()<<" comparisons="<<comparisons<<"\n";
}
