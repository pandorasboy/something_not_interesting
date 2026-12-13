#pragma once
#include "gt403/tree_copy_bulk.hpp"

namespace gt403::InlineTreeCopyModel {
using TreeCopyBulkModel::U;
using TreeCopyBulkModel::Bytes;
using TreeCopyBulkModel::Node;
using TreeCopyBulkModel::Read;
using TreeCopyBulkModel::Write;
using Allocation=std::array<U,3>;
struct Result { U root; std::vector<Allocation> allocations; };

// Independent right-first recursive traversal. Preserve bytes outside
// the four-byte color, three links and exact observed payload width.
class Copy {
    const std::map<U,Bytes>& source;
    std::vector<Node>& dest;
    std::size_t allocation_size,payload_width,next=0;
    std::set<U> visited;
    std::vector<Allocation> allocations;
    U subtree(U src,U parent) {
        if (!src) return 0;
        if (!visited.insert(src).second || next>=dest.size())
            throw std::invalid_argument("tree topology");
        const auto& from=source.at(src);
        auto& to=dest[next++];
        if (from.size()!=allocation_size+32 || to.bytes.size()!=allocation_size+32 ||
            Read(from,0,4)>1) throw std::invalid_argument("node storage");
        allocations.push_back({0x1778ac4,allocation_size,to.address});
        std::copy_n(from.begin()+32,payload_width,to.bytes.begin()+32);
        Write(to.bytes,0,Read(from,0,4),4);
        Write(to.bytes,8,parent);
        const auto right=subtree(Read(from,24),to.address);
        const auto left=subtree(Read(from,16),to.address);
        Write(to.bytes,24,right);
        Write(to.bytes,16,left);
        return to.address;
    }
public:
    Copy(const std::map<U,Bytes>& s,std::vector<Node>& d,std::size_t a,std::size_t w):
        source(s),dest(d),allocation_size(a),payload_width(w) {}
    Result run(U root,U parent) {
        if (!root || source.empty() || source.size()>7 || source.size()!=dest.size() ||
            !((allocation_size==40 && (payload_width==2 || payload_width==8)) ||
              (allocation_size==48 && payload_width==16) || (allocation_size==56 && payload_width==24)))
            throw std::invalid_argument("fixture domain");
        std::set<U> addresses;
        for (const auto& n:dest) if (!n.address || source.count(n.address) ||
            !addresses.insert(n.address).second) throw std::invalid_argument("destination");
        const U out=subtree(root,parent);
        if (next!=dest.size() || visited.size()!=source.size())
            throw std::invalid_argument("unreachable node");
        return {out,allocations};
    }
};
}
