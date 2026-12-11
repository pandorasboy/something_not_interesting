#pragma once
#include "direct_forwarding.hpp"
namespace gt403::FramedDelegationModel {
using Word=std::uint64_t;
using Registers=std::array<Word,31>;
using Clobber=std::array<Word,19>;
using Path=gt403::ForwardingContractModel::Path;
using Memory=gt403::ForwardingContractModel::Memory;
using Binding=gt403::DirectForwardingModel::Binding;
struct Contract {Binding binding;Word target,slot;std::array<Path,31> before,after;};
struct Result {Registers before{},after{};std::set<Word> reads;Word target=0;};
inline Word expression(const Path& p,const Registers& args,const Clobber& changed,const Memory& mem,
                       Word root,Word sp,std::set<Word>& reads){
    Word v=0;
    if(p.base==UINT64_MAX){if(!p.offsets.empty())throw std::invalid_argument("literal");return p.delta;}
    if(p.base==UINT64_MAX-1)v=sp;
    else if(p.base==UINT64_MAX-2)v=root;
    else if(p.base<31)v=args.at(p.base);
    else if(p.base>=32&&p.base<51)v=changed.at(p.base-32);
    else throw std::invalid_argument("expression source");
    for(auto off:p.offsets){
        if(p.base>8||off%8||off>16384||!v||v>UINT64_MAX-off)throw std::invalid_argument("field path");
        reads.insert(v+off);v=mem.at(v+off);
    }
    return v+p.delta;
}
template<class Callback> Result delegate(const Contract& c,const Registers& args,const Memory& mem,Word bias,Word root,Word sp,Word imported,Callback&& callback){
    Result r;Clobber none{};
    for(unsigned i=0;i<31;++i)r.before[i]=expression(c.before[i],args,none,mem,root,sp,r.reads);
    r.target=c.binding==Binding::import_plt?imported:bias+c.target;
    if(c.binding!=Binding::defined_text){r.before[16]=bias+c.slot;r.before[17]=r.target;}
    const auto changed=callback(r.target,r.before);
    for(unsigned i=0;i<31;++i)r.after[i]=expression(c.after[i],args,changed,mem,root,sp,r.reads);
    return r;
}
}
