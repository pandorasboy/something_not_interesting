#pragma once
#include <cstdint>
#include <stdexcept>
#include <string_view>

namespace gt403::library {
using Word=std::uint64_t;
enum class Query { allocator_max_size, pair_first_reference, null_deleter_query,
                   stored_pointer_nonnull, allocator_not_equal_false };
// These are non-owning observations of exact native library helpers.
// A nonzero stored pointer does not establish lifetime, dereference safety,
// allocation, ownership, or actual reference-count implementation.
struct LibraryQueryModel {
    Word va;
    std::string_view native_symbol;
    Query query;
    Word parameter;
    Word read(Word argument,Word stored_pointer) const {
        switch(query) {
        case Query::allocator_max_size:return parameter;
        case Query::pair_first_reference:return argument;
        case Query::null_deleter_query:return 0;
        case Query::stored_pointer_nonnull:return stored_pointer!=0;
        case Query::allocator_not_equal_false:return 0;
        }
        throw std::logic_error("unknown library query");
    }
};
}
