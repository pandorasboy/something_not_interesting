#pragma once
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string_view>

namespace gt403::avatar {
// A logical snapshot of the exact observed fields, NOT a native class layout.
// Offset suffixes are decimal original evidence offsets; no unverified field
// names, enum representations, ownership or virtual-table slots are asserted.
struct RenderOwnerFields {
    std::uint32_t word8{},word32{},word36{};
};
struct RenderDataFields {
    std::uint8_t byte7230{};
    std::uint32_t word7372{};
};
enum class Rule {
    constant_bool,constant_word,constant_float,flag,nullable_flag,
    matching_flag,owner_equal,argument_equal,argument_not_equal,
    argument_below,owner_constant_equal,owner_or_one
};
struct AvatarPropertyModel {
    std::uint64_t elf_va;
    std::string_view native_symbol;
    Rule rule;
    std::uint32_t parameter;
    bool predicate(const RenderOwnerFields& owner,const RenderDataFields* data,
                   std::uint32_t argument) const {
        switch(rule) {
        case Rule::constant_bool:return parameter!=0;
        case Rule::flag:
            if(!data)throw std::invalid_argument("native property requires render data");
            return (data->byte7230&1)==0;
        case Rule::nullable_flag:return data&&(data->byte7230&1)==0;
        case Rule::matching_flag:return data&&(data->byte7230&1)==0&&data->word7372==owner.word8;
        case Rule::owner_equal:return argument==(parameter==8?owner.word8:owner.word32);
        case Rule::argument_equal:return argument==parameter;
        case Rule::argument_not_equal:return argument!=parameter;
        case Rule::argument_below:return argument<parameter;
        case Rule::owner_constant_equal:return owner.word36==parameter;
        case Rule::owner_or_one:return argument==owner.word32||argument==1;
        default:throw std::invalid_argument("not a predicate");
        }
    }
    std::uint32_t word() const {
        if(rule!=Rule::constant_word)throw std::invalid_argument("not a word property");
        return parameter;
    }
    float scalar() const {
        if(rule!=Rule::constant_float)throw std::invalid_argument("not a float property");
        static_assert(sizeof(float)==sizeof(parameter),"binary32 storage required");
        float value;
        std::memcpy(&value,&parameter,sizeof(value));
        return value;
    }
};
}
