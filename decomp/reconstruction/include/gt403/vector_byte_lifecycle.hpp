#pragma once
#include "gt403/vector_byte_fill.hpp"

namespace gt403 {
// Bounded logical byte-vector storage contract, with caller-provided
// allocation outcome. No real allocator, ownership, or native ABI.
struct ByteVectorLifecycle {
    static std::uint64_t apply(unsigned kind,std::vector<std::uint8_t>& object,
        std::vector<std::uint8_t>& storage,std::uint64_t base,
        std::uint64_t allocation,std::size_t count,std::uint8_t value) {
        if (kind>5 || object.size()<24 || (count==0)!=(allocation==0))
            throw std::invalid_argument("domain");
        if (count && (allocation<base || allocation-base>storage.size() ||
                      count>storage.size()-(allocation-base)))
            throw std::invalid_argument("span");
        if (kind<=2) {
            ByteVectorFill::put(object,0,allocation);
            ByteVectorFill::put(object,8,allocation);
            ByteVectorFill::put(object,16,allocation+count);
            if (kind==0) ByteVectorFill::apply(object,storage,base,count,value);
        } else if (kind==3) {
            return allocation;
        } else if (kind==5) {
            const auto begin=ByteVectorFill::get(object,0);
            const auto finish=ByteVectorFill::get(object,8);
            const auto end=ByteVectorFill::get(object,16);
            if (begin!=allocation || finish<begin || finish>end || end-begin!=count)
                throw std::invalid_argument("destruction span");
        }
        // Successful typed deallocation callback changes no retained
        // fixture bytes; no read of freed storage or real free.
        return 0;
    }
};
}
