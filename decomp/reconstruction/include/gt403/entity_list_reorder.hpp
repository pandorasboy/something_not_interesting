#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::EntityListReorderModel {
using U=std::uint64_t;
using Node=std::array<U,3>;
using Nodes=std::array<Node,6>;
struct Input {U sentinel,target,kind,count;std::array<U,6> addresses;std::array<U,2> head;Nodes nodes;};
struct Result {std::array<U,2> head;Nodes nodes;U freed=0,allocated=0,removed=0;};
inline Result Evaluate(const Input& x){
    if(x.kind>4||x.count>5)throw std::invalid_argument("bounded list");
    Result r{x.head,x.nodes};
    auto index=[&](U p){for(unsigned i=0;i<x.count;++i)if(x.addresses[i]==p)return i;throw std::invalid_argument("list pointer");};
    auto next=[&](U p)->U&{return p==x.sentinel?r.head[0]:r.nodes[index(p)][0];};
    auto prev=[&](U p)->U&{return p==x.sentinel?r.head[1]:r.nodes[index(p)][1];};
    U p=r.head[0];unsigned visits=0;
    while(p!=x.sentinel){
        if(++visits>x.count)throw std::invalid_argument("cycle");
        auto& n=r.nodes[index(p)];
        const bool component=x.kind==2||x.kind==3;
        if(n[2]==x.target&&(component||n[2])){
            if(component)n[2]=0;
            prev(n[0])=n[1];next(n[1])=n[0];
            r.freed=p;
            if(x.kind==4){r.removed=1;return r;}
            if(!x.target)return r;
            const U at=(x.kind==0||x.kind==3)?r.head[0]:x.sentinel;
            const U before=prev(at);
            const U fresh=x.addresses[5];
            r.nodes[5]={at,before,x.target};next(before)=fresh;prev(at)=fresh;
            r.allocated=24;return r;
        }
        p=n[0];
    }
    if(x.kind<2)throw std::invalid_argument("error path excluded");
    return r;
}
}
