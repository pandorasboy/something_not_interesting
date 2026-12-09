#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string_view>
#include <map>

namespace gt403::properties {
// Raw native evidence words, not inferred coordinate, enum or class types.
// The initializer map is a logical set of writes relative to the object;
// it deliberately makes no ABI or whole-object-layout claim.
enum class ImmutableRule { scalar, pair, initialize };
struct ImmutablePropertyModel {
    std::uint64_t elf_va;
    std::string_view native_symbol;
    ImmutableRule rule;
    unsigned size,offset;
    bool clear144;
    std::array<std::uint8_t,16> bytes;
    std::uint32_t word(unsigned start) const {
        if(start+4>size)throw std::out_of_range("property word");
        std::uint32_t result=0;
        for(unsigned j=0;j<4;++j)result|=std::uint32_t(bytes[start+j])<<(8*j);
        return result;
    }
    float scalar() const {
        if(rule!=ImmutableRule::scalar||size!=4)throw std::logic_error("not scalar");
        auto bits=word(0);
        float result;
        static_assert(sizeof(result)==sizeof(bits),"binary32 storage");
        std::memcpy(&result,&bits,sizeof(result));
        return result;
    }
    std::array<std::uint32_t,2> pair() const {
        if(rule!=ImmutableRule::pair||size!=8)throw std::logic_error("not pair");
        return {word(0),word(4)};
    }
    void initialize(std::map<unsigned,std::uint8_t>& fields) const {
        if(rule!=ImmutableRule::initialize||size>bytes.size())throw std::logic_error("not initializer");
        for(unsigned i=0;i<size;++i)fields[offset+i]=bytes[i];
        if(clear144)for(unsigned i=144;i<148;++i)fields[i]=0;
    }
};
}
