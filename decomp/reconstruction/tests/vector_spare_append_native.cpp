#include "gt403/vector_spare_append.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::VectorSpareAppend;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-vector-spare-append-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,base,src;unsigned seed,stride,count,cap;
    auto read=[&](Bytes& b){for(auto& x:b){unsigned w;if(!(f>>w)||w>255)return false;x=std::uint8_t(w);}return true;};
    while(f>>va){
        if(!(f>>seed>>stride>>count>>cap>>base>>src)||seed>=32||!stride||stride>512||count>=cap||cap>8||
           !seen[va].insert(seed).second)return 3;
        Bytes initial(cap*stride),source(stride),snapshot(stride),want(cap*stride);
        std::array<U,3> layout{};std::array<U,4> event{};
        if(!read(initial)||!read(source)||!read(snapshot))return 4;
        for(auto& x:layout)if(!(f>>x))return 5;
        if(!read(want))return 6;
        for(auto& x:event)if(!(f>>x))return 7;
        auto got=Append(base,src,stride,count,cap,initial,snapshot);
        if(got.layout!=layout||got.payload!=want||got.construct!=event){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 8;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 9;
    for(const auto& item:seen)if(item.second.size()!=32)return 10;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
