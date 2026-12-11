#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ScarfCapeModel {
using W=std::uint32_t;
using U=std::uint64_t;
using GameStateModel::from_bits;
using Frames=std::array<W,48>;
struct Input {
    W tick,flags,cached,divisor,frame,alt,second_count,present,tree_hit,ground,action,vx,vy,linked,linkflag;
    W negative_count,positive_count;
    std::array<W,10> count;
    std::array<Frames,10> source;
    std::array<W,3> old_count;
    std::array<Frames,3> old;
};
struct Result {
    W cached,divisor,frame,alt;
    std::array<W,3> count;
    std::array<Frames,3> data;
};
inline void Copy(Result& r,const Input& x,unsigned dst,unsigned src){
    if(x.count[src]>24)throw std::invalid_argument("capacity");
    for(unsigned i=0;i<2*x.count[src];++i)r.data[dst][i]=x.source[src][i];
    r.count[dst]=x.count[src];
}
inline void UpdateAnimFrames(Result& r,const Input& x){
    r.cached=8;
    Copy(r,x,1,4);Copy(r,x,2,5);
    if(from_bits(x.vy)<0){Copy(r,x,1,8);Copy(r,x,2,9);r.cached=x.negative_count;}
    else if(from_bits(x.vy)>0||(x.linked&&x.linkflag)){Copy(r,x,1,6);Copy(r,x,2,7);r.cached=x.positive_count;}
}
inline void UpdateCapeAnim(Result& r,const Input& x){
    r.cached=0;
    if(x.action==4){Copy(r,x,0,3);r.cached=4;r.divisor=100;return;}
    if(x.ground&&from_bits(x.vx)!=0){Copy(r,x,0,2);r.cached=4;r.divisor=200;return;}
    const bool rising=!x.ground&&from_bits(x.vy)>0;
    Copy(r,x,0,rising?1:0);r.cached=1;
}
inline void Base(Result& r,const Input& x){
    if(x.flags&1u){if(!r.cached)r.cached=r.count[0];if(r.cached&&r.cached<0x80000000u)r.frame=RendererStateModel::Frame(x.tick,r.divisor,r.cached);}
    if(x.flags&32u)r.alt=RendererStateModel::Frame(x.tick,r.divisor,x.second_count);
}
inline Result Evaluate(unsigned kind,const Input& x){
    Result r{x.cached,x.divisor,x.frame,x.alt,x.old_count,x.old};
    if(kind==0||kind==2){
        if(!x.present||x.tree_hit)return r;
    }
    if(kind<=1)UpdateAnimFrames(r,x);else UpdateCapeAnim(r,x);
    if(kind==0||kind==2)Base(r,x);
    return r;
}
}
