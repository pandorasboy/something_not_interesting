#pragma once
#include "gt403/vector_byte_fill.hpp"

namespace gt403 {
// Normal successful initialization of an empty vector from disjoint bytes.
// The allocation result is a synthetic logical address, supplied by the caller.
struct ByteVectorRange {
    static void apply(std::vector<std::uint8_t>& object,
                      const std::vector<std::uint8_t>& source,std::size_t offset,std::size_t count,
                      std::vector<std::uint8_t>& storage,std::uint64_t base,std::uint64_t allocation) {
        if (object.size()<24 || offset>source.size() || count>source.size()-offset)
            throw std::invalid_argument("source");
        if (count) {
            if (allocation<base || allocation-base>storage.size() ||
                count>storage.size()-(allocation-base) || count>UINT64_MAX-allocation)
                throw std::invalid_argument("allocation");
            std::copy_n(source.begin()+static_cast<std::ptrdiff_t>(offset),count,
                        storage.begin()+static_cast<std::ptrdiff_t>(allocation-base));
        } else if (allocation) throw std::invalid_argument("non-null zero allocation");
        ByteVectorFill::put(object,0,allocation);
        ByteVectorFill::put(object,16,allocation+count);
        ByteVectorFill::put(object,8,allocation+count);
    }
};
}
