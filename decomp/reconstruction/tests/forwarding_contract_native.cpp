#include "gt403/forwarding_contract.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::ForwardingContractModel;
static bool path(std::istream& f,Path& p){
    Word n;if(!(f>>p.base>>n>>p.delta)||n>5||(p.base!=UINT64_MAX&&p.base>=29))return false;
    p.offsets.resize(n);for(auto& x:p.offsets)if(!(f>>x)||x>16384||x%8)return false;
    return true;
}
int main(int argc,char**argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-forwarding-v1")return 2;
    f>>std::hex;Word va,n;std::set<Word> roots;std::size_t total=0;
    while(f>>va>>n){
        if(va==0&&n==0){std::string extra;if(f>>extra)return 2;break;}
        if(!va||n<1||n>2||!roots.insert(va).second)return 2;
        Contract c;c.arms.resize(n);
        for(auto& arm:c.arms){
            Word dispatch,nonzero;if(!(f>>dispatch>>nonzero)||dispatch>1||nonzero>1)return 2;
            arm.dispatch=dispatch;arm.nonzero=nonzero;
            if(!path(f,arm.guard)||!path(f,arm.target))return 2;
            for(auto& p:arm.outputs)if(!path(f,p))return 2;
        }
        for(Word seed=0;seed<8;++seed){
            Word s,callback,response,dispatched,target,result,count;
            if(!(f>>s>>callback>>response>>dispatched>>target>>result>>count)||s!=seed||dispatched>1||count>64)return 2;
            Registers args{},expected{};
            for(auto& v:args)if(!(f>>v))return 2;
            Memory memory;
            for(Word i=0;i<count;++i){Word at,v;if(!(f>>at>>v)||!memory.emplace(at,v).second)return 2;}
            for(auto& v:expected)if(!(f>>v))return 2;
            unsigned calls=0;
            auto actual=forward(c,args,memory,[&](Word at,const Registers& out){
                if(at!=callback||out!=expected)throw std::runtime_error("forwarded callback boundary");
                ++calls;return response;
            });
            std::set<Word> reads;for(auto& p:memory)reads.insert(p.first);
            if(actual.dispatched!=bool(dispatched)||calls!=dispatched||actual.target!=target||actual.result!=result||actual.outputs!=expected||actual.reads!=reads){
                std::cerr<<"forwarding mismatch "<<std::hex<<va<<" seed "<<seed<<'\n';return 1;
            }
            ++total;
        }
    }
    if(!f.eof()||va!=0||n!=0||roots.empty())return 2;
    std::cout<<total<<" independent native/compiled forwarding boundary cases passed\n";
}
