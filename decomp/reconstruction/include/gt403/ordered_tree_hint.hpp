#pragma once
#include "gt403/ordered_tree_position.hpp"
namespace gt403::OrderedTreeHint {
using namespace gt403::OrderedTreePosition;
inline Result LocateHint(U obj,U key,U query,U root,U end,U hint,const std::map<U,Node>& nodes){
    std::vector<U> inorder;
    auto walk=[&](auto&& self,U v,unsigned depth)->void{
        if(!v)return;
        if(depth>nodes.size())throw std::invalid_argument("cycle");
        const auto& node=nodes.at(v);
        self(self,node.left,depth+1);inorder.push_back(v);self(self,node.right,depth+1);
    };
    walk(walk,root,0);
    if(inorder.size()!=nodes.size())throw std::invalid_argument("tree");
    Result result{{0,end},{}};
    auto cmp=[&](U a,U b){
        U av=a==key?query:nodes.at(a-32).key,bv=b==key?query:nodes.at(b-32).key;
        bool less=av<bv;result.events.push_back({obj,a,b,less});return less;
    };
    auto fallback=[&](){
        auto r=Locate(obj,key,query,root,end,nodes);
        result.events.insert(result.events.end(),r.events.begin(),r.events.end());result.pair=r.pair;
        return result;
    };
    if(hint==end){
        if(!inorder.empty()&&cmp(inorder.back()+32,key)){result.pair={0,inorder.back()};return result;}
        return fallback();
    }
    auto it=std::find(inorder.begin(),inorder.end(),hint);
    if(it==inorder.end())throw std::invalid_argument("hint");
    if(cmp(key,hint+32)){
        if(it==inorder.begin()){result.pair={hint,hint};return result;}
        auto before=*(it-1);
        if(cmp(before+32,key)){
            result.pair=nodes.at(before).right?std::array<U,2>{hint,hint}:std::array<U,2>{0,before};return result;
        }
        return fallback();
    }
    if(cmp(hint+32,key)){
        if(it+1==inorder.end()){result.pair={0,hint};return result;}
        auto after=*(it+1);
        if(cmp(key,after+32)){
            result.pair=nodes.at(hint).right?std::array<U,2>{after,after}:std::array<U,2>{0,hint};return result;
        }
        return fallback();
    }
    result.pair={hint,0};return result;
}
}
