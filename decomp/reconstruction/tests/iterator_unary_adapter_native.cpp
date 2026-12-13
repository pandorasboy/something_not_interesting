#include "gt403/iterator_unary_adapter.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
using namespace gt403::IteratorUnaryAdapter;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-iterator-unary-adapter-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;
    U va,state,element,target,response,want,a,b,c;unsigned seed;
    while(f>>va){
        if(!(f>>seed>>state>>element>>target>>response>>want>>a>>b>>c)||seed>=32||!state||!element||!target||
           response>1||!seen[va].insert(seed).second)return 3;
        unsigned calls=0;
        auto got=Apply(target,element,[&](U x){++calls;if(x!=element)throw std::invalid_argument("args");return response!=0;});
        if(calls!=1||got.value!=want||got.event!=std::array<U,3>{a,b,c})return 4;
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 5;
    for(const auto& item:seen)if(item.second.size()!=32)return 6;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
