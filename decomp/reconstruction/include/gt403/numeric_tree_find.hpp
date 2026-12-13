#pragma once
#include <cstdint>
#include <vector>
#include <utility>
namespace gt403::NumericTreeFindModel {
using U=std::uint64_t;
using Entry=std::pair<U,U>;
// Independent result selection from the bounded ordered key snapshot.
// Actual native path reads and pointer traversal are checked in replay.
inline U Find(const std::vector<Entry>& nodes,U key,U end){
    for(auto entry:nodes)if(entry.second==key)return entry.first;
    return end;
}
}
