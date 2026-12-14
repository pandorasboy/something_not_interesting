#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
#include <map>
#include <algorithm>
namespace gt403::ContainerFrontier {
using U=std::uint64_t;
using Words=std::vector<U>;
using Event=std::array<U,6>;
constexpr U OBJ=0x800100,MAP=0x900100,SRC=0x1100100,ALLOC=OBJ+0x200;
struct Result {Words output;std::vector<Event> events;};
using Targets=std::map<U,U>;
inline Result Delete(U p,const Targets& t){
    Result r{{0},{}};
    if(p){r.events.push_back({0,t.at(0),p,0,0,0});r.events.push_back({1,t.at(1),p,0,0,0});}
    return r;
}
inline Result Cache(U src,const Words& dst,const Words& source,const Words& guid,const Words& result,const Targets& t){
    if(dst.size()!=64||source.size()!=64||guid.size()!=16||result.size()!=24)throw std::invalid_argument("snapshot sizes");
    Result r{{OBJ},{{2,t.at(2),OBJ,src,0,OBJ},{3,t.at(3),OBJ+16,src+16,0,OBJ+16}}};
    r.output.insert(r.output.end(),guid.begin(),guid.end());r.output.insert(r.output.end(),result.begin(),result.end());
    r.output.insert(r.output.end(),source.begin()+40,source.begin()+56);r.output.insert(r.output.end(),dst.begin()+56,dst.end());
    return r;
}
inline Result Destroy(U stride,U start,U n,const Words& bases,const Words& first,const Words& last,const Targets& t){
    if(!stride||stride>512||bases.size()!=5||first.size()!=4||last.size()!=4)throw std::invalid_argument("iterator domain");
    U count=512/stride,block=count*stride;
    if(start+n>=bases.size()*count)throw std::invalid_argument("range");
    Words iter=first;Result r{};
    for(U i=0;i<n;++i){
        r.events.push_back({4,t.at(4),ALLOC,iter[0],0,0});
        iter[0]+=stride;
        if(iter[0]==iter[2]){
            iter[3]+=8;
            auto p=bases.at((iter[3]-MAP)/8);
            iter[0]=iter[1]=p;iter[2]=p+block;
        }
    }
    if(iter!=last)throw std::invalid_argument("last");
    r.output=iter;return r;
}
inline Result Push(U stride,U size,U lo,U hi,U fresh,Words obj,Words map,const Words& supplied,const Targets& t){
    if(!stride||stride>512||obj.size()!=10||map.size()!=size||hi<=lo||hi+1>=size||supplied.size()!=stride)
        throw std::invalid_argument("capacity-fit domain");
    const U count=512/stride,block=count*stride,cur=obj[6];
    if(cur!=obj[7]+block-stride||obj[9]!=MAP+8*hi)throw std::invalid_argument("finish");
    Result r{{},{{5,t.at(5),OBJ,count,0,fresh},{6,t.at(6),OBJ,cur,SRC,0}}};
    map[hi+1]=fresh;obj[6]=obj[7]=fresh;obj[8]=fresh+block;obj[9]+=8;
    r.output=obj;r.output.insert(r.output.end(),map.begin(),map.end());r.output.insert(r.output.end(),supplied.begin(),supplied.end());
    return r;
}
}
