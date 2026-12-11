#pragma once
#include "forwarding_contract.hpp"
namespace gt403::DirectForwardingModel {
using gt403::ForwardingContractModel::Word;
using gt403::ForwardingContractModel::Registers;
using gt403::ForwardingContractModel::Memory;
using gt403::ForwardingContractModel::Path;
using gt403::ForwardingContractModel::Result;
using gt403::ForwardingContractModel::evaluate;
enum class Binding {defined_text,defined_plt,import_plt};
struct Contract {Binding binding;Word target_va,slot_va;std::array<Path,29> outputs;};
template<class Callback> Result delegate(const Contract& c,const Registers& incoming,const Memory& fields,Word bias,Word import_address,Callback&& callback){
    Result r;
    for(unsigned i=0;i<r.outputs.size();++i)r.outputs[i]=evaluate(c.outputs[i],incoming,fields,r.reads);
    r.target=c.binding==Binding::import_plt?import_address:bias+c.target_va;
    if(c.binding!=Binding::defined_text){
        r.outputs[16]=bias+c.slot_va;r.outputs[17]=r.target;
    }
    r.dispatched=true;r.result=callback(r.target,r.outputs);
    return r;
}
}
