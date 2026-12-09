#pragma once
#include <cstdint>
#include <stdexcept>
#include <string_view>

namespace gt403::vectors {
// Named component-address and comparison contracts. Addresses are raw
// native words, not dereferenceable host pointers; no object extent or ABI
// is inferred. Floating comparison admits normal finite numbers and zeros.
using Word=std::uint64_t;
struct Memory {
    virtual ~Memory()=default;
    virtual Word load(Word address,unsigned bytes)=0;
};
enum class Query { index_address, equal, not_equal };
struct VectorQueryModel {
    Word va;
    std::string_view native_symbol;
    Query query;
    unsigned dimensions,component_bytes;
    bool floating;
    static bool equal_component(Word a,Word b,unsigned bytes,bool fp) {
        if(!fp)return a==b;
        const Word sign=Word(1)<<(bytes*8-1);
        const Word exp=bytes==4?0x7f800000ULL:0x7ff0000000000000ULL;
        const Word frac=bytes==4?0x007fffffULL:0x000fffffffffffffULL;
        const auto admissible=[&](Word x) {
            return (x&exp)!=exp&&((x&exp)!=0||(x&frac)==0);
        };
        if(!admissible(a)||!admissible(b))throw std::runtime_error("outside guarded vector FP comparison domain");
        return a==b||((a&~sign)==0&&(b&~sign)==0);
    }
    Word read(Memory& memory,Word owner,Word argument) const {
        if(query==Query::index_address)
            return owner+Word(static_cast<std::uint32_t>(argument))*component_bytes;
        for(unsigned i=0;i<dimensions;++i) {
            const Word a=memory.load(owner+i*component_bytes,component_bytes);
            const Word b=memory.load(argument+i*component_bytes,component_bytes);
            if(!equal_component(a,b,component_bytes,floating))return query==Query::not_equal;
        }
        return query==Query::equal;
    }
};
}
