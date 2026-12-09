#pragma once
#include <cstdint>
#include <map>
#include <stdexcept>
#include <string_view>

namespace gt403::core_fields {
using Word=std::uint64_t;
using Bytes=std::map<Word,std::uint8_t>;
// Evidence-relative field operations, not native object declarations.
enum class Rule { load, address, float_load, pointer_offset, bit, equal, unequal,
                  mask_nonzero, constant, store_arg, clear, bool_store, float_store,
                  store_constant, add, sub, arg_add, arg_or, arg_bic, arg_xor, copy };
struct Memory {
    Bytes writes;
    Word load(Word address,unsigned size) const {
        Word value=0;
        for(unsigned i=0;i<size;++i) {
            const Word a=address+i;
            const auto it=writes.find(a);
            const auto b=it==writes.end()?static_cast<std::uint8_t>(a^(a>>8)^0x5a):it->second;
            value|=Word(b)<<(8*i);
        }
        return value;
    }
    void store(Word address,unsigned size,Word value) {
        for(unsigned i=0;i<size;++i) writes[address+i]=static_cast<std::uint8_t>(value>>(8*i));
    }
};
struct Model {
    Word va;
    std::string_view name;
    Rule rule;
    unsigned offset,size;
    Word parameter;
    // offset and size denote observed successful accesses only.
    // The result is a raw return-channel word, not an inferred C++ ABI type.
    Word read(const Memory& mem,Word owner,Word arg) const {
        switch(rule) {
        case Rule::load: case Rule::float_load: return mem.load(owner+offset,size);
        case Rule::address: return owner+offset;
        case Rule::pointer_offset: return mem.load(owner+offset,size)+parameter;
        case Rule::bit: return (mem.load(owner+offset,size)>>parameter)&1;
        case Rule::equal: return mem.load(owner+offset,size)==parameter;
        case Rule::unequal: return mem.load(owner+offset,size)!=parameter;
        case Rule::mask_nonzero: return (mem.load(owner+offset,size)&arg)!=0;
        case Rule::constant: return parameter;
        default: throw std::logic_error("not a read model");
        }
    }
    void write(Memory& mem,Word owner,Word arg,Word vector_low) const {
        Word value=0;
        switch(rule) {
        case Rule::store_arg: value=arg; break;
        case Rule::clear: break;
        case Rule::bool_store: value=arg&1; break;
        case Rule::float_store: value=vector_low; break;
        case Rule::store_constant: value=parameter; break;
        case Rule::add: value=mem.load(owner+offset,size)+parameter; break;
        case Rule::sub: value=mem.load(owner+offset,size)-parameter; break;
        case Rule::arg_add: value=mem.load(owner+parameter,size)+arg; break;
        case Rule::arg_or: value=mem.load(owner+parameter,size)|arg; break;
        case Rule::arg_bic: value=mem.load(owner+parameter,size)&~arg; break;
        case Rule::arg_xor: value=mem.load(owner+parameter,size)^arg; break;
        case Rule::copy: value=mem.load(owner+parameter,size); break;
        default: throw std::logic_error("not a write model");
        }
        mem.store(owner+offset,size,value);
    }
};
}
