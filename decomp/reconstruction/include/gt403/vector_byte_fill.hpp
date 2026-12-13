#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace gt403 {
// Independent bounded model: storage has already been reserved.
// Logical addresses are fixture tokens, not host pointers.
struct ByteVectorFill {
    static std::uint64_t get(const std::vector<std::uint8_t>& b, std::size_t p) {
        std::uint64_t x=0;
        for (std::size_t i=0;i<8;++i) x |= std::uint64_t(b.at(p+i)) << (8*i);
        return x;
    }
    static void put(std::vector<std::uint8_t>& b,std::size_t p,std::uint64_t x) {
        for (std::size_t i=0;i<8;++i) b.at(p+i)=static_cast<std::uint8_t>(x>>(8*i));
    }
    static void apply(std::vector<std::uint8_t>& object,std::vector<std::uint8_t>& storage,
                      std::uint64_t base,std::size_t count,std::uint8_t value) {
        if (object.size()<24) throw std::invalid_argument("object");
        const auto first=get(object,0), old_finish=get(object,8), limit=get(object,16);
        if (old_finish!=first || limit<first || limit-first!=count)
            throw std::invalid_argument("reserved span");
        if (count) {
            if (first<base || first-base>storage.size() || count>storage.size()-(first-base))
                throw std::invalid_argument("storage");
            auto offset=static_cast<std::size_t>(first-base);
            std::fill_n(storage.begin()+static_cast<std::ptrdiff_t>(offset),count,value);
        } else if (first && (first<base || first-base>storage.size())) {
            throw std::invalid_argument("empty storage");
        }
        put(object,8,limit);
    }
};
}
