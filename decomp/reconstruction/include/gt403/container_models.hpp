#pragma once
#include <cstdint>

namespace gt403::containers {
// Logical non-owning handles and observed fields. These are semantic
// models of library operations, not native libstdc++ class layouts.
using Handle=std::uint64_t;
struct PointerIteratorModel {
    Handle current{};
    static PointerIteratorModel from_pointer(Handle p) { return {p}; }
    static PointerIteratorModel from_reference(const Handle& p) { return {p}; }
    static PointerIteratorModel null() { return {}; }
    const Handle& base() const { return current; }
    Handle dereference_address() const { return current; }
    Handle arrow_address() const { return current; }
    // Preconditions: the result remains in the valid pointer range.
    PointerIteratorModel& advance(std::uint64_t element_stride) {
        current+=element_stride;return *this;
    }
    PointerIteratorModel& retreat(std::uint64_t element_stride) {
        current-=element_stride;return *this;
    }
    bool equal(const PointerIteratorModel& rhs) const { return current==rhs.current; }
    bool not_equal(const PointerIteratorModel& rhs) const { return current!=rhs.current; }
};
struct NodeLinksModel {
    Handle left{},right{};
    Handle left_node() const { return left; }
    Handle right_node() const { return right; }
};
struct TreeHeaderModel {
    Handle header_address{};
    std::uint32_t color{};
    Handle root{},leftmost{},rightmost{};
    std::uint64_t count{};
    Handle begin_node() const { return root; }
    Handle end_node() const { return header_address; }
    Handle root_node() const { return root; }
    Handle& root_reference() { return root; }
    Handle& leftmost_reference() { return leftmost; }
    Handle& rightmost_reference() { return rightmost; }
    std::uint64_t size() const { return count; }
    // Native _M_initialize writes these fields only; count is not reset here.
    void initialize() {
        color=0;root=0;leftmost=header_address;rightmost=header_address;
    }
};
struct VectorSpanModel {
    Handle begin{},end{},allocation_end{};
    std::uint64_t element_stride{};
    // Preconditions: nonzero verified stride; ordered aligned bounds in one
    // valid allocation, or the all-null empty state. No allocation/ownership.
    std::uint64_t size() const { return (end-begin)/element_stride; }
    std::uint64_t capacity() const { return (allocation_end-begin)/element_stride; }
};

// The four fields are logical iterator values supplied to the recovered
// distance operation; they do not assert a compiler-specific object layout.
struct DequeIteratorFields {
    Handle current{},first{},last{},node{};
};
struct DequeDistanceModel {
    static std::int64_t distance(const DequeIteratorFields& first,
                                 const DequeIteratorFields& last,
                                 std::uint64_t element_bytes,
                                 std::uint64_t block_elements) {
        const auto delta=[](Handle a,Handle b) {
            return static_cast<std::int64_t>(a)-static_cast<std::int64_t>(b);
        };
        return static_cast<std::int64_t>(block_elements)*
                   (delta(last.node,first.node)/8-1)
            +delta(last.current,last.first)/static_cast<std::int64_t>(element_bytes)
            +delta(first.last,first.current)/static_cast<std::int64_t>(element_bytes);
    }
};
}
