#pragma once
#include <array>
#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <vector>
namespace gt403::ForwardingContractModel {
using Word=std::uint64_t;
using Registers=std::array<Word,29>;
using Memory=std::map<Word,Word>;
struct Path {Word base=UINT64_MAX, delta=0;std::vector<Word> offsets;};
struct Arm {bool dispatch=false,nonzero=false;Path guard,target;std::array<Path,29> outputs;};
struct Contract {std::vector<Arm> arms;};
struct Result {bool dispatched=false;Word target=0,result=0;Registers outputs{};std::set<Word> reads;};
inline Word evaluate(const Path& path,const Registers& incoming,const Memory& fields,std::set<Word>& reads){
    if(path.base==UINT64_MAX){
        if(!path.offsets.empty())throw std::invalid_argument("literal pointer path");
        return path.delta;
    }
    Word v=incoming.at(path.base);
    for(auto off:path.offsets){
        if(path.base>8||off>16384||off%8||v==0||v>UINT64_MAX-off)throw std::invalid_argument("pointer path");
        reads.insert(v+off);v=fields.at(v+off);
    }
    return v+path.delta;
}
// Explicit external callback, only the boundary contract is reconstructed.
template<class Callback> Result forward(const Contract& contract,const Registers& incoming,const Memory& fields,Callback&& callback){
    Result r;
    if(contract.arms.empty()||contract.arms.size()>2)throw std::invalid_argument("arms");
    const Arm* arm=&contract.arms[0];
    if(contract.arms.size()==2){
        const auto nonzero=evaluate(arm->guard,incoming,fields,r.reads)!=0;
        arm=&contract.arms.at(nonzero?1:0);
        if(arm->nonzero!=nonzero)throw std::invalid_argument("guard");
    }
    for(unsigned i=0;i<r.outputs.size();++i)r.outputs[i]=evaluate(arm->outputs[i],incoming,fields,r.reads);
    if(arm->dispatch){
        r.target=evaluate(arm->target,incoming,fields,r.reads);
        r.dispatched=true;r.result=callback(r.target,r.outputs);
    }else r.result=r.outputs[0];
    return r;
}
}
