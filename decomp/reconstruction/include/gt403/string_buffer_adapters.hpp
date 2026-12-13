#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <vector>

namespace gt403 {
// Independent bounded logical-byte model, including four-byte little-endian
// character units without asserting host wchar_t ABI.
struct StringBufferAdapters {
    static std::uint64_t apply(unsigned kind,unsigned width,std::size_t count,
        std::uint32_t value,std::uint64_t source,std::uint64_t dest,
        std::uint64_t base,std::vector<std::uint8_t>& b) {
        if (kind>3 || (width!=1 && width!=4) || count>b.size()/width || dest<base)
            throw std::invalid_argument("domain");
        const auto n=count*width;
        const auto off=dest-base;
        if (off>b.size() || n>b.size()-off || off%width)
            throw std::invalid_argument("destination");
        if (kind<2) {
            if (source<base || source-base>b.size() || n>b.size()-(source-base) || (source-base)%width)
                throw std::invalid_argument("source");
            const auto s=source-base;
            if (kind==0 && n && !(s+n<=off || off+n<=s))
                throw std::invalid_argument("overlapping copy");
            if (n) {
                if (kind==0) std::copy_n(b.begin()+static_cast<std::ptrdiff_t>(s),n,b.begin()+static_cast<std::ptrdiff_t>(off));
                else std::memmove(b.data()+off,b.data()+s,n);
            }
        } else {
            for (std::size_t i=0;i<count;++i)
                for (unsigned j=0;j<width;++j)
                    b.at(off+i*width+j)=static_cast<std::uint8_t>(value>>(j*8));
        }
        return kind==3?dest:0;
    }
};
}
