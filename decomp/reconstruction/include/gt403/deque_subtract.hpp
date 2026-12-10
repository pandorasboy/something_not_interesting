#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>

namespace gt403::DequeSubtractModel {
struct Iterator {
    std::uint64_t current, first, last, node;
};
using Blocks = std::array<std::uint64_t, 9>;

// Bounded synthetic storage, not a claim about libstdc++ object ABI.
inline Iterator subtract(Iterator value, std::int64_t distance,
                         std::uint64_t element_bytes, std::uint64_t node_base,
                         const Blocks& blocks) {
    if (element_bytes == 0 || element_bytes > 512 || value.node < node_base ||
        (value.node-node_base)%8 != 0 || value.current < value.first ||
        (value.current-value.first)%element_bytes != 0)
        throw std::invalid_argument("invalid iterator fields");
    const auto count=static_cast<std::int64_t>(512/element_bytes);
    const auto node=static_cast<std::int64_t>((value.node-node_base)/8);
    const auto index=static_cast<std::int64_t>((value.current-value.first)/element_bytes);
    if (node>=static_cast<std::int64_t>(blocks.size()) || value.first!=blocks.at(node) ||
        value.last!=value.first+count*element_bytes || index>=count ||
        distance < -3*count || distance > 3*count)
        throw std::invalid_argument("outside bounded domain");
    auto offset=index-distance;
    auto shift=offset/count;
    auto remainder=offset%count;
    if (remainder<0) { --shift; remainder+=count; }
    const auto destination=node+shift;
    if (destination<0 || destination>=static_cast<std::int64_t>(blocks.size()))
        throw std::out_of_range("outside synthetic node map");
    const auto first=blocks.at(destination);
    return {first+remainder*element_bytes,first,first+count*element_bytes,
            node_base+static_cast<std::uint64_t>(destination)*8};
}

inline Iterator& subtract_assign(Iterator& value, std::int64_t distance,
                                std::uint64_t element_bytes, std::uint64_t node_base,
                                const Blocks& blocks) {
    value=subtract(value,distance,element_bytes,node_base,blocks);
    return value;
}
} // namespace gt403::DequeSubtractModel
