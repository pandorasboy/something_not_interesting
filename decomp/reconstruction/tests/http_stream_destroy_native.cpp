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
    W n,sw,lo,hi,cut,kind,has_vptr,final_vptr,obj,map,sp,initial_outer,count_word,final_outer,root;
    V offsets,blocks,controls,counts,header,elements;
    V apply() {
        const W start=kind==3?cut:lo;
        for(W j=start;j<hi;++j) {
            if(has_vptr) elements.at(j*sw+1)=final_vptr;
            for(W o:offsets) {
                W &p=elements.at(j*sw+o/8);
                if(p) {
                    const auto it=std::find(controls.begin(),controls.end(),p);
                    if(it==controls.end()) throw std::runtime_error("unknown owner");
                    W &c=counts.at(static_cast<std::size_t>(it-controls.begin()));
                    if(c<2) throw std::runtime_error("terminal release");
                    --c;
                }
                p=0;
            }
        }
        V events;
        if(kind==2&&root==0x16ab474) {
            for(W j=lo/n;j<=hi/n;++j) events.insert(events.end(),{1,obj,blocks.at(j),n});
            events.insert(events.end(),{3,sp-0x30-0x20-0x70-0x28,map,8});
        } else if(kind==3||kind==4) {
            for(W j=start/n+1;j<=hi/n;++j) events.insert(events.end(),{1,obj,blocks.at(j),n});
            W b=blocks.at(start/n);
            header[6]=b+(start%n)*sw*8;
            header[7]=b;header[8]=b+n*sw*8;header[9]=map+8*(start/n);
        }
        V out={final_outer,count_word};out.insert(out.end(),header.begin(),header.end());out.insert(out.end(),elements.begin(),elements.end());out.insert(out.end(),counts.begin(),counts.end());
        out.push_back(events.size()/4);out.insert(out.end(),events.begin(),events.end());
        V order;auto add=[&](W a,W b){for(W j=a;j<b;++j)order.push_back(blocks.at(j/n)+(j%n)*16);};
        if(root==0x141fa7c){}else if(lo/n==hi/n)add(lo,hi);else{add((lo/n+1)*n,(hi/n)*n);add(lo,(lo/n+1)*n);add((hi/n)*n,hi);}
        out.push_back(order.size());out.insert(out.end(),order.begin(),order.end());return out;
    }
};
int main(int argc,char**argv) {
    if(argc!=2)return 1;
    std::ifstream f(argv[1]);std::string line;std::getline(f,line);
    if(line!="gt403-http-stream-destroy-v1")return 3;
    std::set<std::pair<W,W>> seen;std::set<W> roots;
    unsigned cases=0;
    while(std::getline(f,line)) {
        std::istringstream s(line);s>>std::hex;
        W root,seed,np;
        Model m{};
        if(!(s>>root>>seed>>m.kind>>m.n>>m.sw>>m.lo>>m.hi>>m.cut>>m.has_vptr>>m.final_vptr>>np))return 4;
        m.root=root;
        if((root!=0x16ab474&&root!=0x141fa7c)||seed>=32||m.kind!=2||m.n!=32||m.sw!=2||m.hi>=3*m.n||m.lo!=m.cut||m.cut>m.hi||np||m.has_vptr||m.final_vptr)return 5;
        auto read=[&](V&v,W n){for(W j=0;j<n;++j){W x;if(!(s>>x))throw std::runtime_error("short fixture");v.push_back(x);}};
        read(m.offsets,np);for(W x:m.offsets)if(x%8||x>=m.sw*8)return 6;
        if(!(s>>m.obj>>m.map>>m.sp))return 7;
        read(m.blocks,3);read(m.controls,3);read(m.counts,3);if(!(s>>m.initial_outer>>m.count_word>>m.final_outer)||!m.initial_outer||!m.final_outer||m.initial_outer==m.final_outer||m.count_word)return 7;read(m.header,10);if(m.header[0]!=m.map||m.header[1]!=8||m.header[5]!=m.map+8*(2+m.lo/m.n)||m.header[9]!=m.map+8*(2+m.hi/m.n))return 7;read(m.elements,3*m.n*m.sw);
        V expected=m.apply(),actual;W x;while(s>>x)actual.push_back(x);
        if(expected!=actual||!seen.insert({root,seed}).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 8;}
        roots.insert(root);++cases;
    }
    const unsigned want=2;
    if(roots.size()!=want||cases!=want*32)return 9;
    std::cout<<roots.size()<<" distinct roots, "<<cases<<" native/compiled comparisons passed\n";
}
