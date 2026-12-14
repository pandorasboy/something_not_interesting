#pragma once
#include "gt403/ordered_tree_hint.hpp"
#include <algorithm>
#include <cstdint>
#include <map>
#include <stdexcept>
#include <vector>
namespace gt403::OrderedTreeStringPosition {
using namespace gt403::OrderedTreePosition;
using Bytes=std::vector<std::uint8_t>;
struct StringNode {U left,right,data;Bytes key;};
struct Result {std::array<U,2> pair;std::vector<Event> events;};
inline Result LocateString(bool hinted,U obj,U key,U root,U end,U hint,U data,
                           const Bytes& query,const std::map<U,StringNode>& nodes){
    // Independent lexical ranking of initialized byte strings, not native
    // comparator results. Reuse the separately verified tree-position model.
    std::vector<Bytes> keys{query};
    for(const auto& kv:nodes)keys.push_back(kv.second.key);
    std::sort(keys.begin(),keys.end());keys.erase(std::unique(keys.begin(),keys.end()),keys.end());
    auto rank=[&](const Bytes& b){return U(std::lower_bound(keys.begin(),keys.end(),b)-keys.begin());};
    std::map<U,Node> numeric;std::map<U,U> ptr{{key,data}};std::map<U,Bytes> strings{{data,query}};
    for(const auto& kv:nodes){
        const auto& n=kv.second;
        numeric.emplace(kv.first,Node{rank(n.key),n.left,n.right});
        ptr.emplace(kv.first+32,n.data);strings.emplace(n.data,n.key);
    }
    auto sem=hinted?gt403::OrderedTreeHint::LocateHint(obj,key,rank(query),root,end,hint,numeric):Locate(obj,key,rank(query),root,end,numeric);
    Result out{sem.pair,{}};
    for(const auto& e:sem.events){
        U a=ptr.at(e[1]),b=ptr.at(e[2]);const auto& aa=strings.at(a);const auto& bb=strings.at(b);
        U n=std::min(aa.size(),bb.size());
        if(!n)continue;
        int diff=0;for(U i=0;i<n;++i)if(aa[i]!=bb[i]){diff=int(aa[i])-int(bb[i]);break;}
        out.events.push_back({a,b,n,std::uint32_t(diff)});
    }
    return out;
}
}
