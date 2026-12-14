#pragma once
#include "gt403/ordered_tree_hint.hpp"
#include <utility>
namespace gt403::OrderedTreeInsertForward {
using namespace gt403::OrderedTreePosition;
using Bytes=std::vector<std::uint8_t>;
using InsertEvent=std::array<U,5>;
struct ForwardResult{U value;Bytes object,node;std::vector<Event> compares;std::vector<InsertEvent> insert;};
// The insertion response is a supplied opaque snapshot, not an actual
// tree insertion or a claim that the post-state is a valid tree.
inline ForwardResult Apply(U obj,U key,U query,U root,U end,U hint,const std::map<U,Node>& nodes,U fresh,
                           Bytes before,Bytes node,const Bytes& after,const Bytes& after_node){
    if(before.size()!=64||after.size()!=64||node.size()!=96||after_node.size()!=96)throw std::invalid_argument("snapshot");
    auto got=gt403::OrderedTreeHint::LocateHint(obj,key,query,root,end,hint,nodes);
    std::vector<InsertEvent> events;
    U result=got.pair[0];
    if(got.pair[1]){events.push_back({obj,got.pair[0],got.pair[1],key,fresh});result=fresh;before=after;node=after_node;}
    return {result,std::move(before),std::move(node),std::move(got.events),std::move(events)};
}
}
