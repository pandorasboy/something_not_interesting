#pragma once
#include "gt403/vector_byte_fill.hpp"

namespace gt403 {
// Independent iterator/receiver model. Output bytes are supplied by a
// synthetic conversion callback. No claim about actual ProfileId values
// or String representation/conversion/lifetime.
struct ProfileStringRange {
    static std::uint64_t apply(unsigned kind,std::vector<std::uint8_t>& object,
        const std::vector<std::uint8_t>& source,std::uint64_t source_base,std::uint64_t first,
        std::size_t count,std::vector<std::uint8_t>& dest,std::uint64_t base,
        std::uint64_t allocation,const std::vector<std::uint8_t>& outcomes) {
        if (kind>1 || object.size()<24 || first<source_base || first-source_base>source.size() ||
            count>(source.size()-(first-source_base))/16 || count>dest.size()/8 ||
            outcomes.size()!=count*8 || (!kind && !count && allocation))
            throw std::invalid_argument("domain");
        if (count && (allocation<base || allocation-base>dest.size() ||
                      count>(dest.size()-(allocation-base))/8))
            throw std::invalid_argument("destination");
        if (!kind) {
            ByteVectorFill::put(object,0,allocation);
            ByteVectorFill::put(object,16,allocation+count*8);
        }
        for (std::size_t i=0;i<count;++i)
            std::copy_n(outcomes.begin()+static_cast<std::ptrdiff_t>(i*8),8,
                        dest.begin()+static_cast<std::ptrdiff_t>(allocation-base+i*8));
        if (!kind) ByteVectorFill::put(object,8,allocation+count*8);
        return kind?allocation+count*8:0;
    }
};
}
