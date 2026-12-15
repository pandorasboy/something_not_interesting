#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
using W=std::uint64_t;
using V=std::vector<W>;
struct Model {
    W kind,n,sw,front,start,finish,source,count,vp,obj,map,srcmap;
    V offsets,scalars,controls,counts,blocks,srcblocks,header,slots,iters,items;
    W& at(W j,W k,W q){return items.at((j*n+k)*sw+q);}
    void it(W k,V&out,W off){
        W p=blocks.at(k/n);
        out.at(off)=p+(k%n)*sw*8;
        out.at(off+1)=p;out.at(off+2)=p+n*sw*8;out.at(off+3)=map+8*(k/n);
    }
    void construct(W s,W d){
        W sj=12+s/n,si=s%n,dj=d/n,di=d%n;
        if(slots.at(dj)!=blocks.at(dj))throw std::runtime_error("unallocated destination");
        at(dj,di,1)=vp;at(dj,di,2)&=0xffffffff00000000ULL;
        for(W off:scalars){
            W shift=(off%8)*8,mask=0xffffffffULL<<shift;
            auto& out=at(dj,di,off/8);
            out=(out&~mask)|(at(sj,si,off/8)&mask);
        }
        for(W off:offsets){
            W ptr=at(sj,si,off/8);
            if(ptr){
                auto i=std::find(controls.begin(),controls.end(),ptr);
                if(i==controls.end())throw std::runtime_error("unknown owner");
                W& c=counts.at(static_cast<std::size_t>(i-controls.begin()));
                if(c>=0x7fffffff)throw std::runtime_error("overflow");
                ++c;
            }
            at(dj,di,off/8)=ptr;
        }
        at(dj,di,sw-1)=at(sj,si,sw-1);
    }
    V apply(){
        const W vacancy=front?start%n:n-1-finish%n;
        const W needed=kind>=5?count:count>vacancy?count-vacancy:0;
        const W nodes=(needed+n-1)/n;
        V events;
        for(W i=1;i<=nodes;++i){
            W j=front?5-i:6+i;
            if(slots.at(j))throw std::runtime_error("occupied slot");
            slots.at(j)=blocks.at(j);events.insert(events.end(),{0,obj,n,0,blocks.at(j)});
        }
        if(kind<3){
            W dest=front?start-count:finish;
            for(W j=0;j<count;++j)construct(source+j,dest+j);
            it(front?start-count:finish+count,header,front?2:6);
        }else if(kind<5)it(front?start-count:finish+count,iters,12);
        V out=header;out.insert(out.end(),slots.begin(),slots.end());out.insert(out.end(),iters.begin(),iters.end());
        out.insert(out.end(),items.begin(),items.end());out.insert(out.end(),counts.begin(),counts.end());
        out.push_back(events.size()/5);out.insert(out.end(),events.begin(),events.end());return out;
    }
};
int main(int argc,char**argv){
    if(argc!=3)return 1;
    const unsigned lane=static_cast<unsigned>(std::stoul(argv[2]));
    if(lane>=9)return 2;
    const W roots[9][7]={
{0x16066ec,0x163b844,0x166356c,0x167d894,0x167d928,0x168d184,0x168d2c4},
 {0x16299c4,0x1655b3c,0x1674838,0x1687ed8,0x1687f60,0x1694220,0x1694360},
 {0x163d5c4,0x1665568,0x167f200,0x168e13c,0x168e1c4,0x1698824,0x1698964},
 {0x16445d0,0x1668ca4,0x1680ebc,0x168fa30,0x168fac4,0x1699320,0x1699460},
 {0x1648c3c,0x166adc0,0x1682678,0x1690d20,0x1690db4,0x1699b44,0x1699c84},
 {0x16518c4,0x16714b8,0x16868a4,0x1693074,0x1693108,0x169aaf4,0x169ac34},
 {0x16587d4,0x167657c,0x1689574,0x16950c8,0x169515c,0x169b7b0,0x169b8f0},
 {0x1659758,0x167742c,0x168a358,0x1695ee4,0x1695f80,0x169c02c,0x169c16c},
 {0x165e5c8,0x167a824,0x168bcdc,0x16972b4,0x1697348,0x169c850,0x169c990},};
    const W strides[]={40,32,32,40,48,40,48,104,48};
    const V ptrs[]={{24},{},{},{24},{24,32},{},{24,32},{32,48,56,64,72,88},{24,32}};
    const V scalars[]={{},{20},{20},{20},{20,24},{20,24},{20},{},{20}};
    // Lane 4 uses one scalar at offset 20; lane 5 has two.
    std::ifstream f(argv[1]);std::string line;std::getline(f,line);
    if(line!="gt403-deque-endpoint-v1")return 3;
    std::set<std::pair<W,W>> seen;std::set<W> accepted;
    while(std::getline(f,line)){
        std::istringstream s(line);s>>std::hex;W root,seed,np,ns;Model m{};
        if(!(s>>root>>seed>>m.kind>>m.n>>m.sw>>m.front>>m.start>>m.finish>>m.source>>m.count>>m.vp>>np))return 4;
        if(seed>=32||m.kind>6||root!=roots[lane][m.kind]||m.sw*8!=strides[lane]||m.n!=512/strides[lane]||np!=ptrs[lane].size()||m.front>1||m.start/m.n!=5||m.finish/m.n!=6)return 5;
        if(m.source+m.count>=4*m.n||m.count>2*m.n+1)return 6;
        auto read=[&](V&v,W n){for(W j=0;j<n;++j){W x;if(!(s>>x))throw std::runtime_error("short fixture");v.push_back(x);}};
        read(m.offsets,np);if(!(s>>ns))return 7;read(m.scalars,ns);
        const V scalar=lane==4?V{20}:scalars[lane];
        if(m.offsets!=ptrs[lane]||m.scalars!=scalar)return 8;
        if(!(s>>m.obj>>m.map>>m.srcmap))return 9;
        read(m.controls,6);read(m.counts,6);read(m.blocks,12);read(m.srcblocks,4);read(m.header,10);read(m.slots,12);read(m.iters,16);read(m.items,16*m.n*m.sw);
        V expected=m.apply(),actual;W x;while(s>>x)actual.push_back(x);
        if(expected!=actual||!seen.emplace(root,seed).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 10;}accepted.insert(root);
    }
    if(accepted.size()!=7||seen.size()!=224)return 11;
    std::cout<<accepted.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
