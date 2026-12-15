#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403 {
struct JobDequeDestroyModel {
    struct Element { std::uint64_t key, pointer; };
    static void Destroy(std::vector<Element>& elements, std::size_t first, std::size_t last,
                        const std::array<std::uint64_t,3>& controls, std::array<std::uint64_t,3>& counts) {
        if (first>last || last>elements.size()) throw std::invalid_argument("invalid range");
        for (auto i=first;i<last;++i) {
            const auto ptr=elements[i].pointer;
            elements[i].pointer=0;
            if (!ptr) continue;
            std::size_t j=0;
            while (j<controls.size() && controls[j]!=ptr) ++j;
            if (j==controls.size() || counts[j]<2) throw std::invalid_argument("nonterminal ownership required");
            --counts[j];
        }
    }
};
}
