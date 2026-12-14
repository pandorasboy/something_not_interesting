#pragma once
#include <array>
#include <cstdint>
#include <map>
#include <stdexcept>
#include <vector>
namespace gt403::TreeAssignModel {
using U=std::uint64_t;
using Words=std::array<U,8>;
using Event=std::array<U,4>;
struct Result{Words object;std::map<U,Words> nodes;std::vector<Event> events;};
inline Result Assign(U obj,U src,Words dst,const Words& source,const std::map<U,Words>& old,
                     const std::map<U,Words>& nodes,const std::map<U,Words>& fresh){
    Result out{dst,fresh,{}};
    if(obj==src)return out;
    auto erase=[&](auto&& self,U v)->void{
        if(!v)return;
        const auto& n=old.at(v);
        self(self,n[3]);out.events.push_back({0,obj,v,0});self(self,n[2]);
    };
    erase(erase,dst[2]);
    out.object[2]=0;out.object[3]=out.object[4]=obj+8;out.object[5]=0;
    auto next=out.nodes.begin();
    auto clone=[&](auto&& self,U v,U parent)->U{
        if(!v)return 0;
        if(next==out.nodes.end())throw std::invalid_argument("clone capacity");
        auto p=next++;const U addr=p->first;
        auto& b=p->second;const auto& a=nodes.at(v);
        out.events.push_back({1,obj,v,addr});
        b[0]=(b[0]&~U(0xffffffff))|(a[0]&0xffffffff);
        b[1]=parent;b[3]=self(self,a[3],addr);b[2]=self(self,a[2],addr);
        return addr;
    };
    if(source[2]){
        U r=clone(clone,source[2],obj+8);
        out.object[2]=r;
        auto extreme=[&](unsigned side){U v=r;while(out.nodes.at(v)[side])v=out.nodes.at(v)[side];return v;};
        out.object[3]=extreme(2);out.object[4]=extreme(3);out.object[5]=source[5];
    }
    if(next!=out.nodes.end())throw std::invalid_argument("clone count");
    return out;
}
}
