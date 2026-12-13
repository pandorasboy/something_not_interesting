#include "gt403/numeric_tree_find.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::NumericTreeFindModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-numeric-tree-find-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,key,end,want;unsigned seed,width,sign,n;
    while(f>>va){
        if(!(f>>seed>>width>>sign>>end>>key>>n)||seed>=32||(width!=4&&width!=8)||sign>1||n>7||!seen[va].insert(seed).second)return 3;
        std::vector<Entry> nodes(n);
        for(auto& e:nodes)if(!(f>>e.first>>e.second))return 4;
        if(!(f>>want))return 5;
        if(Find(nodes,key,end)!=want){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 6;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 7;
    for(const auto& item:seen)if(item.second.size()!=32)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
