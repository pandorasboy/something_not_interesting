#include "gt403/iterator_predicate_search.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::IteratorPredicateSearch;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-iterator-predicate-search-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;
    U va,first,want;unsigned seed,kind,stride,n,count;
    while(f>>va){
        if(!(f>>seed>>kind>>stride>>first>>n)||seed>=32||kind>1||n>15||
           !seen[va].insert(seed).second)return 3;
        std::vector<unsigned> responses(n);
        for(auto& x:responses)if(!(f>>x)||x>1)return 4;
        if(!(f>>want>>count)||count>n)return 5;
        std::vector<std::pair<U,U>> calls(count);
        for(auto& e:calls)if(!(f>>e.first>>e.second))return 6;
        auto got=Find(first,stride,responses);
        if(got.position!=want||got.calls!=calls){
            std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 7;
        }
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 8;
    for(const auto& item:seen)if(item.second.size()!=32)return 9;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
