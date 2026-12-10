#include "gt403/angle_normalize.hpp"

#include <cfenv>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

namespace {
float from_bits(std::uint32_t bits) {
    float value;
    __builtin_memcpy(&value, &bits, sizeof(value));
    return value;
}
std::uint32_t to_bits(float value) {
    std::uint32_t bits;
    __builtin_memcpy(&bits, &value, sizeof(bits));
    return bits;
}
}

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    std::ifstream fixtures(argv[1]);
    std::string line;
    if (!std::getline(fixtures, line) || line != "gt403-angle-normalize-v1") return 2;
    unsigned count = 0;
    while (std::getline(fixtures, line)) {
        std::istringstream row(line);
        std::string method, trailing;
        std::uint32_t current, expected, expected_fpsr;
        unsigned seed, trace_count, read_count, write_count;
        if (!(row >> method >> std::hex >> current >> expected >> expected_fpsr >> seed
                  >> trace_count >> read_count)) return 2;
        std::uint32_t reads = 0;
        for (unsigned i = 0, offset; i < read_count; ++i) {
            if (!(row >> offset) || offset > 3) return 2;
            reads |= 1u << offset;
        }
        if (!(row >> write_count)) return 2;
        std::uint32_t writes = 0;
        for (unsigned i = 0, offset; i < write_count; ++i) {
            if (!(row >> offset) || offset > 3) return 2;
            writes |= 1u << offset;
        }
        if (row >> trailing || seed > 1 || trace_count == 0 || read_count != 4 ||
            (write_count != 0 && write_count != 4))
            return 2;
        if (reads != 0xf || (write_count == 4 && writes != 0xf) ||
            std::fesetround(FE_TONEAREST) != 0 ||
            std::feclearexcept(FE_ALL_EXCEPT) != 0) return 2;
        const auto input = from_bits(current);
        const auto result = method == "normalize"
            ? gt403::AngleNormalizeModel::normalize(input)
            : method == "normalize_180"
                ? gt403::AngleNormalizeModel::normalize_180(input)
                : throw std::runtime_error("method");
        const auto exceptions = std::fetestexcept(FE_ALL_EXCEPT);
        const auto last_operation_fpsr = exceptions & FE_INEXACT ? 16u : 0u;
        if ((exceptions & ~FE_INEXACT) || to_bits(result.value) != expected ||
            result.fpsr != expected_fpsr || (last_operation_fpsr & ~result.fpsr) ||
            result.wrote != (write_count == 4)) {
            std::cerr << method << " case " << std::dec << count << " seed " << seed
                      << " trace " << trace_count << " differs: input=" << std::hex << current
                      << " expected=" << expected << " actual=" << to_bits(result.value)
                      << " fpsr=" << expected_fpsr << '/' << result.fpsr
                      << " last-op=" << last_operation_fpsr
                      << " wrote=" << result.wrote << '/' << (write_count == 4) << '\n';
            return 1;
        }
        ++count;
    }
    if (!fixtures.eof() || count != 104) return 2;
    std::cout << count << " native/compiled CL_Angle normalization cases passed\n";
}
