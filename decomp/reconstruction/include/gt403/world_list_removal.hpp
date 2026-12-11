#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::WorldListRemovalModel {
using U=std::uint64_t;
using Node=std::array<U,3>;
using Nodes=std::array<Node,5>;
struct Input {U sentinel,target,all,count; std::array<U,5> addresses;std::array<U,2> head;Nodes nodes;};
struct Result {std::array<U,2> head;Nodes nodes;std::array<U,5> freed{};U count=0;};
inline Result Remove(const Input& x){
    Result r{x.head,x.nodes};
    if(x.count>5||x.all>1)throw std::invalid_argument("bounded list");
    if(x.all&&!x.target)return r;
    auto index=[&](U p){for(unsigned i=0;i<x.count;++i)if(x.addresses[i]==p)return i;throw std::invalid_argument("list pointer");};
    auto next=[&](U p)->U&{return p==x.sentinel?r.head[0]:r.nodes[index(p)][0];};
    auto prev=[&](U p)->U&{return p==x.sentinel?r.head[1]:r.nodes[index(p)][1];};
    U p=r.head[0];unsigned visits=0;
    while(p!=x.sentinel){
        if(++visits>x.count)throw std::invalid_argument("list cycle");
        auto& n=r.nodes[index(p)];U following=n[0];
        if(n[2]==x.target){
            prev(n[0])=n[1];next(n[1])=n[0];
            r.freed[r.count++]=p;
            if(!x.all)break;
        }
        p=following;
    }
    return r;
}
}
