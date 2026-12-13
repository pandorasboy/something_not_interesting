#pragma once
#include <array>
#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <vector>
namespace gt403::TreeEraseBulkModel {
using U=std::uint64_t;
using Event=std::array<U,5>;
using Links=std::map<U,std::array<U,2>>;
inline std::vector<Event> Execute(const Links& nodes,U root,bool subtree,U destroy,U deallocate){
    std::vector<Event> out;std::set<U> visited;
    auto dispose=[&](U v){if(destroy)out.push_back({0,destroy,v+32,0,0});out.push_back({1,deallocate,0x800100,v,1});};
    auto walk=[&](auto&& self,U v)->void{
        if(!v)return;
        if(!visited.insert(v).second||visited.size()>7)throw std::invalid_argument("tree topology");
        const auto children=nodes.at(v);
        if(subtree)self(self,children[1]);
        dispose(v);
        if(subtree)self(self,children[0]);
    };
    walk(walk,root);
    if(visited.size()!=nodes.size())throw std::invalid_argument("unreachable node");
    return out;
}
}
