#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::JobDestructorForwardingModel {
using U=std::uint64_t;
using Bytes=std::array<std::uint8_t,512>;
using Event=std::array<U,3>;
struct Model {
    Bytes obj;
    U dp,jp,hp,member,base;
    std::array<U,2> a,h;
    std::array<U,4> f;
    std::vector<Event> ev;
    U get(unsigned off){U v=0;for(unsigned i=0;i<8;++i)v|=U(obj.at(off+i))<<(8*i);return v;}
    void put(unsigned off,U v){for(unsigned i=0;i<8;++i)obj.at(off+i)=std::uint8_t(v>>(8*i));}
    void call(U target,unsigned off){if(!target)throw std::invalid_argument("target");ev.push_back({0,target,0x800100+off});}
    void autoPtr(unsigned j,unsigned off,bool derived=false){U p=get(off);if(p){if(p!=(derived?0xd00100:0xa00100+j*0x100000)||!a.at(j))throw std::invalid_argument("pointer");ev.push_back({1,a.at(j),p});}}
    void facade(unsigned off){call(f[0],off+24);call(f[1],off+16);call(f[2],off+8);call(f[3],off);}
    void http(unsigned off){put(off,hp);call(h[0],off+16);call(h[1],off);}
    void job(){put(0,jp);autoPtr(0,0xd8);autoPtr(1,0xd0);http(0xb8);facade(0x98);call(base,0);}
    void execute(unsigned kind,unsigned index,unsigned off,bool derivedAuto){
        switch(kind){case 0:autoPtr(index,0);break;case 1:facade(0);break;case 2:http(0);break;case 3:job();break;case 4:put(0,dp);if(derivedAuto)autoPtr(1,off,true);else call(member,off);job();break;default:throw std::invalid_argument("kind");}
    }
};
}
