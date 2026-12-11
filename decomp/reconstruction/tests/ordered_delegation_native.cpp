#include "gt403/ordered_delegation.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::OrderedDelegationModel;
static bool path(std::istream& f,Path& p){
    Word n;if(!(f>>p.base>>n>>p.delta)||n>5||
      !(p.base<=30||(p.base>=32&&p.base<108)||p.base>=UINT64_MAX-2))return false;
    p.offsets.resize(n);for(auto& x:p.offsets)if(!(f>>x)||x>16384||x%8)return false;
    return true;
}
int main(int argc,char**argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-ordered-delegation-v1")return 2;
    f>>std::hex;Word va,n,frame;std::set<Word> roots;std::size_t total=0;bool ended=false;
    while(f>>va>>n>>frame){
        if(!va&&!n&&!frame){std::string extra;if(f>>extra)return 2;ended=true;break;}
        if(!va||n<2||n>4||frame>32||!roots.insert(va).second)return 2;
        Contract c;c.calls.resize(n);std::set<Word> imported;
        for(auto& call:c.calls){
            Word mode;if(!(f>>mode>>call.target>>call.slot)||mode>2)return 2;
            call.binding=static_cast<Binding>(mode);
            if(mode==2)imported.insert(call.slot);
            for(auto& p:call.inputs)if(!path(f,p))return 2;
        }
        for(auto& p:c.after)if(!path(f,p))return 2;
        std::vector<Word> offsets;
        for(Word i=0;i<frame;++i){
            Word off;if(!(f>>off)||off<UINT64_MAX-255||off>UINT64_MAX-7||off%8)return 2;
            Path p;if(!path(f,p)||!c.frame.emplace(off,std::move(p)).second)return 2;
            offsets.push_back(off);
        }
        for(Word seed=0;seed<8;++seed){
            Word s,bias,count;if(!(f>>s>>bias>>count)||s!=seed||count>64||bias!=0x40000000ULL+((seed&1)<<32))return 2;
            Registers args{},after{};std::vector<Clobber> changed(n);std::vector<Word> targets(n);
            std::vector<Registers> snapshots(n);
            for(auto& x:args)if(!(f>>x))return 2;
            for(auto& v:changed)for(auto& x:v)if(!(f>>x))return 2;
            for(auto& x:targets)if(!(f>>x))return 2;
            Memory mem;for(Word i=0;i<count;++i){Word at,v;if(!(f>>at>>v)||!mem.emplace(at,v).second)return 2;}
            for(auto& r:snapshots)for(auto& x:r)if(!(f>>x))return 2;
            for(auto& x:after)if(!(f>>x))return 2;
            std::map<Word,Word> expected_frame,imports;
            for(auto off:offsets){Word value;if(!(f>>value))return 2;expected_frame.emplace(off,value);}
            Word index=0;for(auto slot:imported)imports[slot]=0x30000+(seed/2)*0x4000+(index++)*0x1000;
            unsigned calls=0;
            auto actual=delegate(c,args,mem,bias,bias+va,0x70800,imports,[&](Word at,const Registers& r){
                if(calls>=n||at!=targets[calls]||r!=snapshots[calls])throw std::runtime_error("ordered callback boundary");
                return changed[calls++];
            });
            std::set<Word> reads;for(auto& p:mem)reads.insert(p.first);
            if(calls!=n||actual.before!=snapshots||actual.after!=after||actual.frame!=expected_frame||actual.reads!=reads){
                std::cerr<<"ordered delegation mismatch "<<std::hex<<va<<" seed "<<seed<<'\n';return 1;
            }
            ++total;
        }
    }
    if(!f.eof()||!ended||roots.empty())return 2;
    std::cout<<total<<" independent native/compiled ordered delegation cases passed\n";
}
