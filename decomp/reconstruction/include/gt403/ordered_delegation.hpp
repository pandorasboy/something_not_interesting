#pragma once
#include "framed_delegation.hpp"
namespace gt403::OrderedDelegationModel {
using Word=std::uint64_t;
using Registers=gt403::FramedDelegationModel::Registers;
using Clobber=gt403::FramedDelegationModel::Clobber;
using Path=gt403::FramedDelegationModel::Path;
using Memory=gt403::FramedDelegationModel::Memory;
using Binding=gt403::FramedDelegationModel::Binding;
struct Boundary {Binding binding;Word target,slot;std::array<Path,31> inputs;};
struct Contract {std::vector<Boundary> calls;std::array<Path,31> after;std::map<Word,Path> frame;};
struct Result {std::vector<Registers> before;Registers after{};std::map<Word,Word> frame;std::set<Word> reads;};
inline Word expression(const Path& p,const Registers& args,const std::vector<Word>& changed,const Memory& mem,
                       Word root,Word sp,std::set<Word>& reads){
    Word v=0;
    if(p.base==UINT64_MAX){if(!p.offsets.empty())throw std::invalid_argument("literal");return p.delta;}
    if(p.base==UINT64_MAX-1)v=sp;
    else if(p.base==UINT64_MAX-2)v=root;
    else if(p.base<31)v=args.at(p.base);
    else if(p.base>=32&&p.base<108)v=changed.at(p.base-32);
    else throw std::invalid_argument("expression source");
    for(auto off:p.offsets){
        if(p.base>8||off%8||off>16384||!v||v>UINT64_MAX-off)throw std::invalid_argument("field path");
        reads.insert(v+off);v=mem.at(v+off);
    }
    return v+p.delta;
}
template<class Callback> Result delegate(const Contract& c,const Registers& args,const Memory& mem,Word bias,Word root,Word sp,
                       const std::map<Word,Word>& imports,Callback&& callback){
    if(c.calls.size()<2||c.calls.size()>4)throw std::invalid_argument("call count");
    Result r;std::vector<Word> changed;
    for(const auto& call:c.calls){
        Registers in{};
        for(unsigned i=0;i<31;++i)in[i]=expression(call.inputs[i],args,changed,mem,root,sp,r.reads);
        const Word target=call.binding==Binding::import_plt?imports.at(call.slot):bias+call.target;
        if(call.binding!=Binding::defined_text){in[16]=bias+call.slot;in[17]=target;}
        r.before.push_back(in);
        const auto values=callback(target,in);
        changed.insert(changed.end(),values.begin(),values.end());
    }
    for(unsigned i=0;i<31;++i)r.after[i]=expression(c.after[i],args,changed,mem,root,sp,r.reads);
    for(const auto& [off,p]:c.frame)r.frame.emplace(off,expression(p,args,changed,mem,root,sp,r.reads));
    return r;
}
}
