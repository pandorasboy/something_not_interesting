#include "gt403/iterator_compaction.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::IteratorCompaction;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-iterator-compaction-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,first,position;unsigned seed,stride,n,ne;
    auto read=[&](Bytes& b){for(auto& x:b){unsigned w;if(!(f>>w)||w>255)return false;x=std::uint8_t(w);}return true;};
    while(f>>va){
        if(!(f>>seed>>stride>>first>>n)||seed>=32||!stride||stride>64||n>15||!seen[va].insert(seed).second)return 3;
        std::vector<unsigned> hits(n);for(auto& x:hits)if(!(f>>x)||x>1)return 4;
        Bytes initial(17*stride),want(17*stride);std::vector<Bytes> snapshots(n,Bytes(stride));
        if(!read(initial))return 5;
        for(auto& x:snapshots)if(!read(x))return 6;
        if(!(f>>position)||!read(want)||!(f>>ne)||ne>2*n)return 7;
        std::vector<Event> events(ne);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 8;
        auto got=Compact(first,stride,hits,initial,snapshots);
        if(got.position!=position||got.payload!=want||got.events!=events){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 9;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 10;
    for(const auto& item:seen)if(item.second.size()!=32)return 11;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
