#pragma once
#include <array>
#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <vector>

namespace gt403::OrderedTreeSearchModel {
using U=std::uint64_t;
struct Node { U rank,left,right; };
using Event=std::array<U,4>;
struct Result { U node; std::vector<Event> comparisons; };
// A typed ordered-key oracle is external to this traversal model.
// The supplied ranks represent only the synthetic strict ordering.
inline Result Search(const std::map<U,Node>& nodes,U receiver,U query_address,U query_rank,
                     U start,U sentinel,bool find) {
    if (nodes.size()>7 || !sentinel || nodes.count(sentinel))
        throw std::invalid_argument("domain");
    std::set<U> visited;
    std::vector<Event> events;
    U candidate=sentinel;
    for (U v=start;v;) {
        if (!visited.insert(v).second) throw std::invalid_argument("cycle");
        const auto& n=nodes.at(v);
        bool less=n.rank<query_rank;
        events.push_back({receiver,v+32,query_address,U(less)});
        if (less) v=n.right;
        else {candidate=v;v=n.left;}
    }
    if (find && candidate!=sentinel) {
        bool less=query_rank<nodes.at(candidate).rank;
        events.push_back({receiver,query_address,candidate+32,U(less)});
        if (less) candidate=sentinel;
    }
    return {candidate,events};
}
}
