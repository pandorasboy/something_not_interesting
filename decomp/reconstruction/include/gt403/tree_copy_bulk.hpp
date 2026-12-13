#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <vector>

namespace gt403::TreeCopyBulkModel {
using U=std::uint64_t;
using Bytes=std::vector<std::uint8_t>;
using Event=std::array<U,5>;
struct Node { U address; Bytes bytes; };
struct Result { U root; std::vector<Event> events; };
inline U Read(const Bytes& b,std::size_t o,unsigned width=8) {
    U x=0;
    for(unsigned i=0;i<width;++i)x|=U(b.at(o+i))<<(8*i);
    return x;
}
inline void Write(Bytes& b,std::size_t o,U x,unsigned width=8) {
    for(unsigned i=0;i<width;++i)b.at(o+i)=static_cast<std::uint8_t>(x>>(8*i));
}
class Copy {
    const std::map<U,Bytes>& source;
    std::vector<Node>& dest;
    U receiver,allocation,copy;
    std::size_t size,next=0;
    std::set<U> visited;
    std::vector<Event> events;
    U subtree(U src,U parent) {
        if(!src)return 0;
        if(!visited.insert(src).second||next>=dest.size())throw std::invalid_argument("tree domain");
        const auto& from=source.at(src);
        auto& to=dest[next++];
        if(from.size()!=size+64||to.bytes.size()!=size+64||Read(from,0,4)>1)throw std::invalid_argument("node domain");
        events.push_back({0,allocation,receiver,1,to.address});
        if(copy)events.push_back({1,copy,to.address+32,src+32,size});
        std::copy_n(from.begin()+32,size,to.bytes.begin()+32);
        Write(to.bytes,0,Read(from,0,4),4);
        Write(to.bytes,8,parent);
        // Original right-first allocation traversal; equivalent recursive
        // formulation of the native left-spine loop.
        Write(to.bytes,24,subtree(Read(from,24),to.address));
        Write(to.bytes,16,subtree(Read(from,16),to.address));
        return to.address;
    }
public:
    Copy(const std::map<U,Bytes>& s,std::vector<Node>& d,U r,U a,U c,std::size_t n):
        source(s),dest(d),receiver(r),allocation(a),copy(c),size(n) {}
    Result run(U root,U parent) {
        if(!root||!size||size>1024||source.empty()||source.size()!=dest.size()||source.size()>7)throw std::invalid_argument("fixture domain");
        const U out=subtree(root,parent);
        if(next!=dest.size()||visited.size()!=source.size())throw std::invalid_argument("unused node");
        return {out,events};
    }
};
}
