#pragma once
#include <array>
#include <algorithm>
#include <cstdint>
#include <map>
#include <stdexcept>
#include <vector>
namespace gt403::OrderedTreePosition {
using U=std::uint64_t;
struct Node {U key,left,right;};
using Event=std::array<U,4>;
struct Result{std::array<U,2> pair;std::vector<Event> events;};
// Independent bounded lookup: descend, then use sorted inorder addresses
// to resolve the predecessor. No mutation or actual key representation.
inline Result Locate(U obj,U key,U query,U root,U end,const std::map<U,Node>& nodes){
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
    U v=root,parent=end;bool left=true;
    while(v){
        const auto& node=nodes.at(v);
        left=query<node.key;
        result.events.push_back({obj,key,v+32,left});
        parent=v;v=left?node.left:node.right;
    }
    U prior=parent;
    if(left){
        auto it=std::find(inorder.begin(),inorder.end(),parent);
        if(it==inorder.begin())return {{0,parent},result.events};
        if(it==inorder.end())throw std::invalid_argument("parent");
        prior=*--it;
    }
    bool less=nodes.at(prior).key<query;
    result.events.push_back({obj,prior+32,key,less});
    result.pair=less?std::array<U,2>{0,parent}:std::array<U,2>{prior,0};
    return result;
}
}
