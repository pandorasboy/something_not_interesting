#pragma once
#include <cstdint>
#include <stdexcept>
#include <string_view>
namespace gt403::helpers {
using Word=std::uint64_t;
enum class Rule { allocator_reference, address_of, iterator_base, allocator_selection_reference,
                  smart_pointer_get, iterator_dereference_address };
// Native address words are evidence, not host pointers. No allocation,
// destruction, reference count, copy/move ownership, or class ABI is modeled.
struct NonOwningHelperModel {
    Word va;
    std::string_view native_symbol;
    Rule rule;
    static constexpr Word allocator_reference(Word owner) noexcept {return owner;}
    static constexpr Word address_of(Word reference) noexcept {return reference;}
    static constexpr Word iterator_base(Word iterator) noexcept {return iterator;}
    static constexpr Word allocator_selection_reference(Word allocator) noexcept {return allocator;}
    static constexpr Word smart_pointer_get(Word stored_address) noexcept {return stored_address;}
    static constexpr Word iterator_dereference_address(Word stored_address) noexcept {return stored_address;}
    Word read(Word argument,Word stored_address) const {
        switch(rule) {
        case Rule::allocator_reference:return allocator_reference(argument);
        case Rule::address_of:return address_of(argument);
        case Rule::iterator_base:return iterator_base(argument);
        case Rule::allocator_selection_reference:return allocator_selection_reference(argument);
        case Rule::smart_pointer_get:return smart_pointer_get(stored_address);
        case Rule::iterator_dereference_address:return iterator_dereference_address(stored_address);
        }
        throw std::logic_error("unknown non-owning helper");
    }
};
}
