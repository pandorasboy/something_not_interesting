#include "gt403/tree_assign.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::TreeAssignModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-tree-assign-v1")return 2;
    f>>std::hex;std::map<U,std::set<U>> seen;U va,seed,obj,src,nn,sn,ret,count;
    auto read=[&](auto& seq){for(auto& x:seq)if(!(f>>x))return false;return true;};
    auto nodes=[&](U n){std::map<U,Words> out;for(U i=0;i<n;++i){U p;Words b{};if(!(f>>p)||!read(b)||!out.emplace(p,b).second)throw std::runtime_error("node input");}return out;};
    try{
        while(f>>va){
            if(!(f>>seed>>obj>>src>>nn>>sn)||seed>=32||nn>7||sn>7||!seen[va].insert(seed).second)return 3;
            Words dst{},source{},want{};if(!read(dst)||!read(source))return 4;
            auto old=nodes(nn),source_nodes=src==obj?old:nodes(sn),fresh=nodes(src==obj?0:sn);
            auto got=Assign(obj,src,dst,source,old,source_nodes,fresh);
            if(!(f>>ret)||ret!=obj||!read(want)||got.object!=want)return 5;
            for(const auto& item:got.nodes){Words expected{};if(!read(expected)||expected!=item.second)return 6;}
            if(!(f>>count)||count>14)return 7;
            std::vector<Event> ev(count);for(auto& e:ev)if(!read(e))return 8;
            if(ev!=got.events){std::cerr<<std::hex<<va<<" seed "<<seed<<"\n";return 9;}
        }
        if(!f.eof()||seen.size()!=std::stoull(argv[2]))return 10;
        for(const auto& item:seen)if(item.second.size()!=32)return 11;
        std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 12;}
}
