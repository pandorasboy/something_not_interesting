#pragma once
#include "gt403/tree_erase_bulk.hpp"
namespace gt403::TreeDirectEraseModel {
using TreeEraseBulkModel::U;
using TreeEraseBulkModel::Links;
using Event=std::array<U,2>;
inline std::vector<Event> Erase(const Links& nodes,U root,U freeEndpoint){
    auto events=TreeEraseBulkModel::Execute(nodes,root,true,0,freeEndpoint);
    std::vector<Event> result;
    for(const auto& e:events)result.push_back({e[1],e[3]});
    return result;
}
}
