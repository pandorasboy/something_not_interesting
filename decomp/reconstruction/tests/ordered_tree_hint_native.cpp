#include "gt403/ordered_tree_hint.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::OrderedTreeHint;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-ordered-tree-hint-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,obj,key,query,root,end,hint;unsigned seed,n,ne;
    while(f>>va){
        if(!(f>>seed>>obj>>key>>query>>root>>end>>hint>>n)||seed>=32||n>7||!seen[va].insert(seed).second)return 3;
        std::map<U,Node> nodes;
        for(unsigned j=0;j<n;++j){U v;Node node{};if(!(f>>v>>node.key>>node.left>>node.right)||!nodes.emplace(v,node).second)return 4;}
        std::array<U,2> want{};
        if(!(f>>want[0]>>want[1]>>ne)||ne>n+5)return 5;
        std::vector<Event> events(ne);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 6;
        auto got=LocateHint(obj,key,query,root,end,hint,nodes);
        if(got.pair!=want||got.events!=events){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 7;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 8;
    for(const auto& item:seen)if(item.second.size()!=32)return 9;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
