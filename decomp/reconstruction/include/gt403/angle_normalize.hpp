#pragma once

#include <cstdint>
#include "gt403/math_rounding.hpp"

namespace gt403::AngleNormalizeModel {

// Provisional bounded semantic models of the two in-place CL_Angle methods.
// The exact endpoint behavior is promoted only after comparison against the
// hash-gated native fixtures; this does not assert the complete CL_Angle ABI.
struct Result {
    float value;
    std::uint32_t fpsr;
    bool wrote;
};

inline Result normalize(float radians) {
    constexpr float full_turn = 6.2831855f;
    std::uint32_t fpsr = 0;
    bool wrote = false;
    while (radians >= full_turn) {
        radians = math_rounding::arithmetic(radians, full_turn, '-', fpsr);
        wrote = true;
    }
    while (radians < 0.0f) {
        radians = math_rounding::arithmetic(radians, full_turn, '+', fpsr);
        wrote = true;
    }
    return {radians, fpsr, wrote};
}

inline Result normalize_180(float radians) {
    constexpr float half_turn = 3.1415927f;
    constexpr float full_turn = 6.2831855f;
    std::uint32_t fpsr = 0;
    bool wrote = false;
    while (radians > half_turn) {
        radians = math_rounding::arithmetic(radians, full_turn, '-', fpsr);
        wrote = true;
    }
    while (radians <= -half_turn) {
        radians = math_rounding::arithmetic(radians, full_turn, '+', fpsr);
        wrote = true;
    }
    return {radians, fpsr, wrote};
}

}  // namespace gt403::AngleNormalizeModel
