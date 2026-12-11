#include "gt403/direct_forwarding.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::DirectForwardingModel;
static bool path(std::istream& f,Path& p){
    Word n;if(!(f>>p.base>>n>>p.delta)||n>5||(p.base!=UINT64_MAX&&p.base>=29))return false;
    p.offsets.resize(n);for(auto& x:p.offsets)if(!(f>>x)||x>16384||x%8)return false;
    return true;
}
int main(int argc,char**argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-direct-forwarding-v1")return 2;
    f>>std::hex;Word va,mode,target,slot;std::set<Word> roots;std::size_t total=0;bool ended=false;
    while(f>>va>>mode>>target>>slot){
        if(va==0&&mode==0&&target==0&&slot==0){std::string extra;if(f>>extra)return 2;ended=true;break;}
        if(!va||mode>2||!roots.insert(va).second||(mode==0&&slot)||(mode!=0&&!slot)||(mode==2&&target)||(mode!=2&&!target))return 2;
        Contract c{static_cast<Binding>(mode),target,slot,{}};
        for(auto& p:c.outputs)if(!path(f,p))return 2;
        for(Word seed=0;seed<8;++seed){
            Word s,bias,callback,response,result,count;
            if(!(f>>s>>bias>>callback>>response>>result>>count)||s!=seed||count>64||
               bias!=0x40000000ULL+((seed&1)<<32))return 2;
            Registers args{},expected{};
            for(auto& v:args)if(!(f>>v))return 2;
            Memory mem;
            for(Word i=0;i<count;++i){Word at,v;if(!(f>>at>>v)||!mem.emplace(at,v).second)return 2;}
            for(auto& v:expected)if(!(f>>v))return 2;
            unsigned calls=0;
            const auto import_address=0x30000ULL+(seed/2)*0x1000;
            auto actual=delegate(c,args,mem,bias,import_address,[&](Word at,const Registers& out){
                if(at!=callback||out!=expected)throw std::runtime_error("direct forwarded boundary");
                ++calls;return response;
            });
            std::set<Word> reads;for(auto& p:mem)reads.insert(p.first);
            if(!actual.dispatched||calls!=1||actual.target!=callback||actual.result!=result||actual.outputs!=expected||actual.reads!=reads){
                std::cerr<<"direct forwarding mismatch "<<std::hex<<va<<" seed "<<seed<<'\n';return 1;
            }
            ++total;
        }
    }
    if(!f.eof()||!ended||roots.empty())return 2;
    std::cout<<total<<" independent native/compiled direct forwarding cases passed\n";
}
