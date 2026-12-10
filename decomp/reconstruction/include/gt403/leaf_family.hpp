#pragma once
#include <array>
#include <atomic>
#include <cstdint>
#include <stdexcept>
namespace gt403::LeafFamilyModel {
// These empty allocator bodies do not write object memory. No construction,
// allocation, destruction or lifetime of an actual allocator is modeled.
inline void allocator_no_object_write() noexcept {}
inline std::uint64_t iterator_identity(std::uint64_t opaque) noexcept {return opaque;}
inline std::uint64_t field_address(std::uint64_t owner,std::uint64_t offset) noexcept {return owner+offset;}
inline std::uint64_t field_value(const std::array<std::uint8_t,8>& field,unsigned width) {
    if(width!=8&&width!=16&&width!=32&&width!=64)throw std::invalid_argument("field width");
    std::uint64_t value=0;
    for(unsigned j=0;j<width/8;++j)value|=std::uint64_t(field[j])<<(8*j);
    return value;
}
// Single-threaded opaque word effect; no claim about synchronization or lifetime.
inline std::uint64_t exchange(std::atomic<std::uint64_t>& word,std::uint64_t replacement) {
    return word.exchange(replacement,std::memory_order_acq_rel);
}
}
