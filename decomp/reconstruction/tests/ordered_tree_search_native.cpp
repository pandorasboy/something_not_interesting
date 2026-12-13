#include "gt403/ordered_tree_search.hpp"
#include <fstream>
#include <iostream>
#include <string>
using namespace gt403::OrderedTreeSearchModel;
int main(int argc,char** argv) {
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-ordered-tree-search-v1")return 2;
    f>>std::hex;
    std::map<U,std::set<unsigned>> seen;
    U va,receiver,query,rank,start,sentinel,result;
    unsigned seed,kind,n;
    while(f>>va) {
        if(!(f>>seed>>kind>>receiver>>query>>rank>>start>>sentinel>>n) ||
           seed>=32 || kind>1 || n>7 || !seen[va].insert(seed).second)return 3;
        std::map<U,Node> nodes;
        for(unsigned i=0;i<n;++i) {
            U p;Node node;
            if(!(f>>p>>node.rank>>node.left>>node.right)||!nodes.emplace(p,node).second)return 4;
        }
        unsigned count;
        if(!(f>>result>>count)||count>8)return 5;
        std::vector<Event> want(count);
        for(auto& e:want)for(auto& x:e)if(!(f>>x))return 6;
        auto got=Search(nodes,receiver,query,rank,start,sentinel,kind!=0);
        if(got.node!=result||got.comparisons!=want){
            std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 7;
        }
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 8;
    for(const auto& item:seen)if(item.second.size()!=32)return 9;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
