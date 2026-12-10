#include "gt403/turn_angle.hpp"

#include <cfenv>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

namespace {
float from_bits(std::uint32_t bits) {
    float value;
    std::memcpy(&value, &bits, sizeof(value));
    return value;
}
std::uint32_t to_bits(float value) {
    std::uint32_t bits;
    std::memcpy(&bits, &value, sizeof(bits));
    return bits;
}
}

int main(int argc, char** argv) {
    if (argc != 2 || std::fesetround(FE_TONEAREST) != 0) return 2;
    std::ifstream fixtures(argv[1]);
    std::string line;
    if (!std::getline(fixtures, line)) return 2;
    unsigned count = 0;
    while (std::getline(fixtures, line)) {
        std::istringstream row(line);
        std::uint32_t current, target, step, expected_result, expected_stored;
        unsigned expected_fpsr, trace_count, seed;
        std::string read_set, write_set, trailing;
        if (!(row >> std::hex >> current >> target >> step >> expected_result >> expected_stored
                  >> expected_fpsr >> trace_count >> seed >> read_set >> write_set) || row >> trailing) return 2;
        if (read_set.rfind("p+0", 0) != 0 || write_set != "p+0,p+1,p+2,p+3") return 2;
        if (std::feclearexcept(FE_ALL_EXCEPT) != 0) return 2;
        const auto result = gt403::TurnAngleModel::turn_toward(
            from_bits(current), from_bits(target), from_bits(step));
        const auto exceptions = std::fetestexcept(FE_ALL_EXCEPT);
        const auto fpsr = exceptions & FE_INEXACT ? 16u : 0u;
        if (to_bits(result.value) != expected_result || to_bits(result.stored) != expected_stored ||
            fpsr != expected_fpsr || (exceptions & ~FE_INEXACT)) {
            std::cerr << "case " << std::dec << count << " seed " << seed
                      << " trace " << trace_count << " differs: inputs=" << std::hex
                      << current << ',' << target << ',' << step
                      << " expected result/stored/fpsr=" << expected_result << ','
                      << expected_stored << ',' << expected_fpsr
                      << " actual=" << to_bits(result.value) << ',' << to_bits(result.stored)
                      << ',' << fpsr << '\n';
            return 1;
        }
        ++count;
    }
    if (!fixtures.eof() || count != 5184) return 2;
    std::cout << count << " direct native/compiled C++ angle cases passed\n";
}
