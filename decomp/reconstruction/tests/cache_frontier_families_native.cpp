#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include <set>
using W=std::uint64_t;
using V=std::vector<W>;
static void check(bool b){if(!b)throw std::runtime_error("cache comparison");}
static void put32(V& v,size_t byte,W x){const size_t j=byte/8;const unsigned shift=(byte%8)*8;check(shift==0||shift==32);v.at(j)=(v.at(j)&~(W(0xffffffff)<<shift))|((x&0xffffffff)<<shift);}
static W get32(const V& v,size_t byte){return (v.at(byte/8)>>((byte%8)*8))&0xffffffff;}
static V model(const V& in){
    size_t i=0;auto get=[&](){return in.at(i++);};
    W root=get(),seed=get(),kind=get(),stride=get(),ao=get(),n=get(),action=get(),sec=get(),ns=get(),res=get(),obj=get(),ent=get(),ctrl=get(),desc=get(),opaque=get(),basepoint=get();
    (void)root;(void)seed;
    check(n<=7&&(stride==48||stride==56||stride==64)&&ao==stride-40&&res>0&&action<=2);
    V hdr,entries,controls,ev,visits,destroyed;
    for(size_t j=0;j<12;++j)hdr.push_back(get());
    for(size_t j=0;j<7*stride/8;++j)entries.push_back(get());
    for(size_t j=0;j<7*3*16;++j)controls.push_back(get());
    check(i==in.size());
    const W freq=1000000000/res, now=static_cast<W>((double(sec*1000000000+ns)*1e9)/double(freq));
    auto event=[&](W a,W b,W c,W d){ev.insert(ev.end(),{a,b,c,d});};
    auto clocks=[&](){event(6,1,sec,ns);event(7,1,0,res);};
    auto invalid=[&](W j){W p=entries.at((j*stride+ao+8)/8);check(p>=ctrl&&p+128<=ctrl+controls.size()*8);return entries.at((j*stride+ao+32)/8)>=now&&(get32(controls,p-ctrl+24)==3||get32(controls,p-ctrl+24)==4);};
    auto release=[&](W j,W off){W& p=entries.at((j*stride+off)/8);if(p){check(p>=ctrl&&p+128<=ctrl+controls.size()*8);W c=get32(controls,p-ctrl+8);check(c>1);put32(controls,p-ctrl+8,c-1);}p=0;};
    W ret=0;
    if(kind==0){hdr[1]=hdr[2]=hdr[3]=0;hdr[10]=desc;put32(hdr,36,opaque);event(1,0,0,0);event(2,1,0,0);event(3,obj+36,opaque,0);}
    else if(kind==1){
        event(4,obj+36,0,0);W cut=n;
        if(action==0)cut=0;
        if(action==1)for(W j=0;j<n;++j){visits.push_back(ent+j*stride);clocks();if(invalid(j))cut=std::min(cut,j);else check(cut==n);}
        if(action==0||cut<n){
            hdr[2]=ent+cut*stride;
            for(W j=cut;j<n;++j){destroyed.push_back(ent+j*stride);entries.at((j*stride+ao)/8)=basepoint;release(j,ao+16);release(j,ao+8);if(ao>8)release(j,8);}
        }
        event(5,obj+36,0,0);
    }else if(kind==2){clocks();visits.push_back(ent);ret=invalid(0);}
    else if(kind==3){hdr[0]=obj+32;event(4,obj+36,0,0);}
    else if(kind==4){clocks();ret=now;}
    else if(kind==5){event(7,1,0,res);ret=freq;}
    else check(false);
    V out={ret};out.insert(out.end(),hdr.begin(),hdr.end());out.insert(out.end(),entries.begin(),entries.end());out.insert(out.end(),controls.begin(),controls.end());out.push_back(ev.size()/4);out.insert(out.end(),ev.begin(),ev.end());out.push_back(visits.size());out.insert(out.end(),visits.begin(),visits.end());out.push_back(destroyed.size());out.insert(out.end(),destroyed.begin(),destroyed.end());return out;
}
int main(int argc,char** argv){
    try{
        check(argc==3);std::ifstream f(argv[1]);std::string line;check(bool(std::getline(f,line))&&line=="gt403-cache-frontier-v1");
        std::set<std::pair<W,W>> seen;std::set<W> roots;
        while(std::getline(f,line)){
            std::istringstream s(line);V all;W x;while(s>>std::hex>>x)all.push_back(x);
            check(all.size()>16);size_t n=16+12+7*all.at(3)/8+7*3*16;check(all.size()>n);
            V in(all.begin(),all.begin()+n),result(all.begin()+n,all.end());check(seen.emplace(in[0],in[1]).second);
            if(model(in)!=result){std::cerr<<"mismatch "<<std::hex<<in[0]<<" seed "<<in[1]<<"\n";return 1;}roots.insert(in[0]);
        }
        check(roots.size()==3&&seen.size()==96);
        std::cout<<"3 roots, 96 native/C++ comparisons passed\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
}
