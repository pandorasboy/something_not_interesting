#pragma once
#include "gt403/avatar_tree_construction.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::TreeInsertBulkModel {
using U=std::uint64_t;
using Bytes=std::vector<std::uint8_t>;
using Event=std::array<U,5>;
struct Tree {
    U obj;
    std::array<U,4> addresses;
    std::array<Bytes,5> blobs;
    U header()const{return obj+8;}
    Bytes& storage(U a){if(a==header())return blobs[0];for(unsigned i=0;i<4;++i)if(a==addresses[i])return blobs[i+1];throw std::invalid_argument("node");}
    U get(U a,unsigned off,unsigned n=8){return AvatarTreeConstructionModel::read(storage(a),off+(a==header()?8:0),n);}
    void put(U a,unsigned off,U value,unsigned n=8){AvatarTreeConstructionModel::write(storage(a),off+(a==header()?8:0),value,n);}
    U root(){return get(header(),8);}
    U parent(U a){return get(a,8);}
    U left(U a){return get(a,16);}
    U right(U a){return get(a,24);}
    bool red(U a){return a&&get(a,0,4)==0;}
    void color(U a,bool black){put(a,0,black,4);}
    void rotate(U a,bool l){
        const unsigned inner=l?16:24,outer=l?24:16;
        U b=get(a,outer),c=get(b,inner),p=parent(a);
        put(a,outer,c);if(c)put(c,8,a);put(b,8,p);
        if(a==root())put(header(),8,b);else if(a==left(p))put(p,16,b);else put(p,24,b);
        put(b,inner,a);put(a,8,b);
    }
    std::vector<Event> Insert(U node,U x,U p,const Bytes& source,unsigned width,bool sign,U alloc,U copy){
        U key=AvatarTreeConstructionModel::read(source,0,width);
        auto order=[&](U k){return k^(sign?(U(1)<<(width*8-1)):0);};
        const bool l=x||p==header()||order(key)<order(get(p,32,width));
        if((p==header()&&root())||(p!=header()&&get(p,l?16:24)))throw std::invalid_argument("occupied");
        auto& dst=storage(node);std::copy(source.begin(),source.end(),dst.begin()+32);
        std::vector<Event> ev{{0,alloc,obj,1,node}};
        if(copy)ev.push_back({1,copy,node+32,0xc00100,source.size()});
        color(node,false);put(node,8,p);put(node,16,0);put(node,24,0);
        put(p,l?16:24,node);
        if(p==header()){put(header(),8,node);put(header(),24,node);}
        else if(l&&p==left(header()))put(header(),16,node);
        else if(!l&&p==right(header()))put(header(),24,node);
        U q=node;
        while(q!=root()&&red(parent(q))){
            U a=parent(q),g=parent(a);bool pl=a==left(g);U uncle=pl?right(g):left(g);
            if(red(uncle)){color(a,true);color(uncle,true);color(g,false);q=g;}
            else {if(q==(pl?right(a):left(a))){q=a;rotate(q,pl);a=parent(q);g=parent(a);}color(a,true);color(g,false);rotate(g,!pl);}
        }
        color(root(),true);put(header(),32,get(header(),32)+1);
        return ev;
    }
};
}
