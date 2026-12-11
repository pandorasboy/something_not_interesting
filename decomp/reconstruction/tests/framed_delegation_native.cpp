#include "gt403/framed_delegation.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::FramedDelegationModel;
static bool path(std::istream& f,Path& p){
    Word n;if(!(f>>p.base>>n>>p.delta)||n>5||
      !(p.base<=30||(p.base>=32&&p.base<=50)||p.base>=UINT64_MAX-2))return false;
    p.offsets.resize(n);for(auto& x:p.offsets)if(!(f>>x)||x>16384||x%8)return false;
    return true;
}
int main(int argc,char**argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-framed-delegation-v1")return 2;
    f>>std::hex;Word va,mode,target,slot;std::set<Word> roots;std::size_t total=0;bool ended=false;
    while(f>>va>>mode>>target>>slot){
        if(!va&&!mode&&!target&&!slot){std::string extra;if(f>>extra)return 2;ended=true;break;}
        if(!va||mode>2||!roots.insert(va).second)return 2;
        Contract c{static_cast<Binding>(mode),target,slot,{},{}};
        for(auto& p:c.before)if(!path(f,p))return 2;
        for(auto& p:c.after)if(!path(f,p))return 2;
        for(Word seed=0;seed<8;++seed){
            Word s,bias,callback,count;
            if(!(f>>s>>bias>>callback>>count)||s!=seed||count>64||bias!=0x40000000ULL+((seed&1)<<32))return 2;
            Registers args{},before{},after{};Clobber changed{};
            for(auto& x:args)if(!(f>>x))return 2;
            for(auto& x:changed)if(!(f>>x))return 2;
            Memory mem;for(Word i=0;i<count;++i){Word at,v;if(!(f>>at>>v)||!mem.emplace(at,v).second)return 2;}
            for(auto& x:before)if(!(f>>x))return 2;
            for(auto& x:after)if(!(f>>x))return 2;
            unsigned calls=0;
            auto actual=delegate(c,args,mem,bias,bias+va,0x70800,0x30000+(seed/2)*0x1000,[&](Word at,const Registers& r){
                if(at!=callback||r!=before)throw std::runtime_error("callback boundary");
                ++calls;return changed;
            });
            if(calls!=1||actual.target!=callback||actual.before!=before||actual.after!=after){
                std::cerr<<"framed delegation mismatch "<<std::hex<<va<<" seed "<<seed<<'\n';return 1;
            }
            ++total;
        }
    }
    if(!f.eof()||!ended||roots.empty())return 2;
    std::cout<<total<<" independent native/compiled framed delegation cases passed\n";
}
