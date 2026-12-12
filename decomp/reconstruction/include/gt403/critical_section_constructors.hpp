#pragma once
#include <array>
#include <cstdint>
#include <cstddef>
#include <stdexcept>
namespace gt403 {
struct CriticalSectionConstructorsModel {
    using Byte=std::uint8_t;
    using Object=std::array<Byte,64>;
    using Events=std::array<std::uint64_t,11>;
    // Successful synthetic pthread boundary only. The opaque four-byte
    // write is a fixture response, not a reconstruction of pthread_mutex_t.
    static Events Construct(Object& o,unsigned kind,std::uint64_t base,
          std::uint64_t attr,std::uint64_t description,std::uint32_t /*line*/,
          std::uint64_t defaultDescription,std::uint32_t opaque) {
        if(kind>1)throw std::invalid_argument("kind");
        const auto mutex=base+4*kind;
        for(unsigned i=0;i<4;++i)o.at(4*kind+i)=static_cast<Byte>(opaque>>(8*i));
        if(kind) {
            const auto v=description?description:defaultDescription;
            for(unsigned i=0;i<8;++i)o.at(48+i)=static_cast<Byte>(v>>(8*i));
        }
        return {1,attr,0,2,attr,1,0,3,mutex,attr,0};
    }
};
}
