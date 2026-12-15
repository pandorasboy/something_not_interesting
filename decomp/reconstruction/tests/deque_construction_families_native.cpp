#include <algorithm>
#include <array>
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
    W kind,n,sw,start,start2,dest,count,count2,vp;
    V offsets,scalars,controls,counts,maps,blocks,iters,items;
    W& at(W j,W k,W q){return items.at((j*4*n+k)*sw+q);}
    void it(W j,W k,W out) {
        const W block=blocks.at(j*4+k/n);
        iters.at(out)=block+(k%n)*sw*8;
        iters.at(out+1)=block;iters.at(out+2)=block+n*sw*8;
        iters.at(out+3)=maps.at(j)+8*(k/n);
    }
    void construct(W j,W k,W d) {
        at(2,d,1)=vp;
        at(2,d,2)&=0xffffffff00000000ULL;
        for(W off:scalars){
            W shift=(off%8)*8;
            W mask=0xffffffffULL<<shift;
            auto& out=at(2,d,off/8);
            out=(out&~mask)|(at(j,k,off/8)&mask);
        }
        for(W off:offsets){
            W ptr=at(j,k,off/8);
            if(ptr){
                auto i=std::find(controls.begin(),controls.end(),ptr);
                if(i==controls.end())throw std::runtime_error("unknown owner");
                W& c=counts.at(static_cast<std::size_t>(i-controls.begin()));
                if(c>=0x7fffffff)throw std::runtime_error("overflow");
                ++c;
            }
            at(2,d,off/8)=ptr;
        }
        if(kind!=8)at(2,d,sw-1)=at(j,k,sw-1);
    }
    V apply(){
        for(W i=0;i<count;++i)construct(0,start+i,dest+i);
        for(W i=0;i<count2;++i)construct(1,start2+i,dest+count+i);
        if(kind<2)it(0,start+count,0);
        if(kind<5)it(2,dest+count+count2,20);
        V out=iters;out.insert(out.end(),items.begin(),items.end());out.insert(out.end(),counts.begin(),counts.end());return out;
    }
};
int main(int argc,char**argv){
    if(argc!=3)return 1;
    unsigned lane=static_cast<unsigned>(std::stoul(argv[2]));
    if(lane>=9)return 2;
    const W roots[9][9]={
 {0x1662f18,0x16981ec,0x168d3fc,0x168d5c4,0x168d4b0,0x167d488,0x1606d98,0x1606d58,0x15b4874},
 {0x1674220,0x169b430,0x1694498,0x1694660,0x169454c,0x1687af8,0x15bbe24,0x15bbde4,0x14190d8},
 {0x167ebe8,0x169d244,0x1698a9c,0x1698c64,0x1698b50,0x168dd5c,0x15c2080,0x15c2040,0x1512e34},
 {0x168089c,0x169d4d0,0x1699598,0x1699760,0x169964c,0x168f650,0x16072b0,0x1607270,0x15238fc},
 {0x1682058,0x169d674,0x1699dbc,0x1699f84,0x1699e70,0x1690940,0x161a288,0x161a248,0x152becc},
 {0x1686284,0x169d9d4,0x169ad6c,0x169af34,0x169ae20,0x1692c94,0x1625678,0x1625638,0x153e910},
 {0x1688f54,0x169df08,0x169ba28,0x169bbf0,0x169badc,0x1694ce8,0x1606a68,0x1606a28,0x154bbd0},
 {0x1689d24,0x169e0ac,0x169c2a4,0x169c46c,0x169c358,0x1695b04,0x1626f08,0x1626ec8,0x154bcb4},
 {0x168b6bc,0x169e250,0x169cac8,0x169cc90,0x169cb7c,0x1696ed4,0x1627304,0x16272c4,0x1555798}};
    const W strides[]={40,32,32,40,48,40,48,104,48};
    const V ptrs[]={{24},{},{},{24},{24,32},{},{24,32},{32,48,56,64,72,88},{24,32}};
    const V scalars[]={{},{20},{20},{20},{20},{20,24},{20},{},{20}};
    const bool simple=lane==1||lane==2||lane==5;
    std::ifstream f(argv[1]);std::string line;std::getline(f,line);
    if(line!="gt403-deque-construction-v1")return 3;
    std::set<std::pair<W,W>> seen;std::set<W> accepted;
    while(std::getline(f,line)){
        std::istringstream s(line);s>>std::hex;W root,seed,np,ns;Model m{};
        if(!(s>>root>>seed>>m.kind>>m.n>>m.sw>>m.start>>m.start2>>m.dest>>m.count>>m.count2>>m.vp>>np))return 4;
        if(seed>=32||m.kind>8||m.kind==5||(simple&&m.kind>=5)||root!=roots[lane][m.kind]||m.sw*8!=strides[lane]||m.n!=512/strides[lane]||np!=ptrs[lane].size())return 5;
        if(m.start+m.count>=4*m.n||m.start2+m.count2>=4*m.n||m.dest+m.count+m.count2>=4*m.n)return 6;
        auto read=[&](V&v,W n){for(W j=0;j<n;++j){W x;if(!(s>>x))throw std::runtime_error("short fixture");v.push_back(x);}};
        read(m.offsets,np);if(!(s>>ns)||ns!=scalars[lane].size())return 7;read(m.scalars,ns);
        if(m.offsets!=ptrs[lane]||m.scalars!=scalars[lane])return 8;
        read(m.controls,6);read(m.counts,6);read(m.maps,3);read(m.blocks,12);read(m.iters,24);read(m.items,12*m.n*m.sw);
        V expected=m.apply(),actual;W x;while(s>>x)actual.push_back(x);
        if(expected!=actual||!seen.emplace(root,seed).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 9;}accepted.insert(root);
    }
    const unsigned want=simple?5:8;
    if(accepted.size()!=want||seen.size()!=want*32)return 10;
    std::cout<<accepted.size()<<" distinct roots, "<<seen.size()<<" native/compiled comparisons passed\n";
}
