#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <map>
#include <utility>
namespace gt403 {
namespace OrderedTreeSingleEraseModel {
using U=std::uint64_t;
using Bytes=std::array<std::uint8_t,64>;
using State=std::map<U,Bytes>;
inline U load(const Bytes& b,std::size_t o,std::size_t n=8) {
    U v=0; for(std::size_t i=0;i<n;++i)v|=U(b.at(o+i))<<(8*i);return v;
}
inline void store(Bytes& b,std::size_t o,U v,std::size_t n=8) {
    for(std::size_t i=0;i<n;++i)b.at(o+i)=std::uint8_t(v>>(8*i));
}
// Independent red-black deletion model over explicit address-keyed snapshots.
// Destroy-node is an opaque normally-returning event, never a real destructor.
inline std::array<U,3> erase(State& s,U obj,U z,U destroy) {
    auto& h=s.at(obj);const U header=obj+8;
    auto get=[&](U p,std::size_t o){return load(s.at(p),o);};
    auto set=[&](U p,std::size_t o,U v){store(s.at(p),o,v);};
    auto color=[&](U p){return p?load(s.at(p),0,4):U(1);};
    auto paint=[&](U p,U c){if(p)store(s.at(p),0,c,4);};
    auto parent=[&](U p){return get(p,8);};
    auto left=[&](U p){return get(p,16);};
    auto right=[&](U p){return get(p,24);};
    auto root=[&](){return load(h,16);};
    auto replace=[&](U old,U replacement){
        U p=parent(old);
        if(p==header)store(h,16,replacement);
        else if(left(p)==old)set(p,16,replacement);
        else if(right(p)==old)set(p,24,replacement);
        else throw std::runtime_error("invalid parent link");
    };
    auto rotate=[&](U p,bool toLeft){
        const std::size_t near=toLeft?16:24, far=toLeft?24:16;
        U q=get(p,far),middle=get(q,near),oldparent=parent(p);
        set(p,far,middle);if(middle)set(middle,8,p);
        replace(p,q);set(q,8,oldparent);set(q,near,p);set(p,8,q);
    };
    auto extreme=[&](U p,bool high){
        std::size_t off=high?24:16;
        while(get(p,off))p=get(p,off);
        return p;
    };
    U y=z,x=0,xparent=0;
    if(left(z)&&right(z)){
        y=extreme(right(z),false);x=right(y);
        set(left(z),8,y);set(y,16,left(z));
        if(y!=right(z)){
            xparent=parent(y);if(x)set(x,8,xparent);
            set(xparent,16,x);set(y,24,right(z));set(right(z),8,y);
        }else xparent=y;
        replace(z,y);set(y,8,parent(z));
        U c=color(y);paint(y,color(z));paint(z,c);y=z;
    }else{
        x=left(z)?left(z):right(z);xparent=parent(z);
        if(x)set(x,8,xparent);
        replace(z,x);
        if(load(h,24)==z)store(h,24,right(z)?extreme(x,false):xparent);
        if(load(h,32)==z)store(h,32,left(z)?extreme(x,true):xparent);
    }
    if(color(y)==1){
        unsigned guard=0;
        while(x!=root()&&color(x)==1){
            if(++guard>32||xparent==header)throw std::runtime_error("invalid black-height");
            bool isLeft=left(xparent)==x;
            const std::size_t near=isLeft?16:24, far=isLeft?24:16;
            U w=get(xparent,far);
            if(!w)throw std::runtime_error("missing sibling");
            if(color(w)==0){
                paint(w,1);paint(xparent,0);rotate(xparent,isLeft);w=get(xparent,far);
            }
            if(color(get(w,near))==1&&color(get(w,far))==1){
                paint(w,0);x=xparent;xparent=parent(x);
            }else{
                if(color(get(w,far))==1){
                    paint(get(w,near),1);paint(w,0);rotate(w,!isLeft);w=get(xparent,far);
                }
                paint(w,color(xparent));paint(xparent,1);paint(get(w,far),1);
                rotate(xparent,isLeft);break;
            }
        }
        paint(x,1);
    }
    const U count=load(h,40);if(!count)throw std::runtime_error("empty erase");
    store(h,40,count-1);
    return {destroy,obj,z};
}
}
}
