#include "gt403/vector_integer_normalize_copy.hpp"
#include <cstdint>
#include <fstream>
#include <iostream>
#include <limits>
#include <set>
#include <sstream>
#include <string>
#include <tuple>

using gt403::geometry::Vector2Value;
using gt403::geometry::VectorIntegerNormalizeCopyModel;

template<class T>
bool compare(std::int64_t x, std::int64_t y, std::int64_t expected_x, std::int64_t expected_y,
             unsigned initial_fpsr, unsigned expected_fpsr) {
    if (x < std::numeric_limits<T>::min() || x > std::numeric_limits<T>::max() ||
        y < std::numeric_limits<T>::min() || y > std::numeric_limits<T>::max())
        return false;
    const Vector2Value<T> source{static_cast<T>(x), static_cast<T>(y)};
    bool inexact = initial_fpsr != 0;
    const auto result = VectorIntegerNormalizeCopyModel<T>::normalize(source, inexact);
    return result.x == expected_x && result.y == expected_y && (inexact ? 16U : 0U) == expected_fpsr;
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: vector_integer_normalize_copy_native fixtures.tsv\n";
        return 2;
    }
    std::ifstream input(argv[1]);
    std::string line;
    if (!std::getline(input, line) ||
        line != "elf_va\tkind\tseed\tx\ty\tresult_x\tresult_y\tinitial_fpsr\tfpsr") {
        std::cerr << "invalid integer normalize-copy fixture header\n";
        return 2;
    }
    std::set<std::tuple<std::string, unsigned, std::int64_t, std::int64_t>> seen;
    while (std::getline(input, line)) {
        std::istringstream row(line);
        std::string va, extra;
        char kind;
        unsigned seed, initial, fpsr;
        std::int64_t x, y, expected_x, expected_y;
        if (!(row >> va >> kind >> seed >> x >> y >> expected_x >> expected_y >> initial >> fpsr) ||
            row >> extra || seed > 1 || initial != 16 * seed || (fpsr != 0 && fpsr != 16) ||
            !seen.emplace(va, seed, x, y).second) {
            std::cerr << "malformed or duplicate fixture: " << line << '\n';
            return 2;
        }
        bool match = false;
        switch (kind) {
        case 'c':
        case 'h': match = compare<std::uint8_t>(x, y, expected_x, expected_y, initial, fpsr); break;
        case 't': match = compare<std::uint16_t>(x, y, expected_x, expected_y, initial, fpsr); break;
        case 's': match = compare<std::int16_t>(x, y, expected_x, expected_y, initial, fpsr); break;
        case 'j': match = compare<std::uint32_t>(x, y, expected_x, expected_y, initial, fpsr); break;
        case 'i': match = compare<std::int32_t>(x, y, expected_x, expected_y, initial, fpsr); break;
        }
        if (!match) {
            std::cerr << "native/compiled integer normalize-copy mismatch: " << line << '\n';
            return 1;
        }
    }
    if (seen.size() != 192) {
        std::cerr << "expected 192 integer normalize-copy cases, got " << seen.size() << '\n';
        return 2;
    }
    std::cout << "192 native/compiled integer normalize-copy cases passed\n";
}
