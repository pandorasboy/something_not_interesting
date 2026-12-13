#pragma once
#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>
namespace gt403::IteratorPredicateSearch {
using U=std::uint64_t;
struct Result { U position; std::vector<std::pair<U,U>> calls; };
inline Result Find(U first,unsigned stride,const std::vector<unsigned>& responses) {
    if (!stride || stride>64 || responses.size()>15) throw std::invalid_argument("domain");
    std::vector<std::pair<U,U>> calls;
    std::vector<U> positions;
    for(std::size_t i=0;i<responses.size();++i)positions.push_back(first+i*stride);
    auto it=std::find_if(positions.begin(),positions.end(),[&](U p){
        auto v=responses.at((p-first)/stride);
        if(v>1)throw std::invalid_argument("response");
        calls.emplace_back(p,v);return v!=0;
    });
    return {it==positions.end()?first+responses.size()*stride:*it,calls};
}
}
