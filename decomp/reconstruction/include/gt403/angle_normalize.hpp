#pragma once

#include <cstdint>
#include "gt403/math_rounding.hpp"

namespace gt403::AngleNormalizeModel {

// Bounded semantic models of the two in-place CL_Angle methods. The fixture
// runner separately verifies the native method's this-pointer return.
struct Result {
    float value;
    std::uint32_t fpsr;
    bool wrote;
};

inline Result normalize(float radians) {
    constexpr float full_turn = 6.2831855f;
    std::uint32_t fpsr = 0;
    while (radians >= full_turn) {
        radians = math_rounding::arithmetic(radians, full_turn, '-', fpsr);
    }
    while (radians < 0.0f) {
        radians = math_rounding::arithmetic(radians, full_turn, '+', fpsr);
    }
    return {radians, fpsr, true};
}

inline Result normalize_180(float radians) {
    constexpr float half_turn = 3.1415927f;
    constexpr float full_turn = 6.2831855f;
    std::uint32_t fpsr = 0;
    while (radians > half_turn) {
        radians = math_rounding::arithmetic(radians, full_turn, '-', fpsr);
    }
    while (radians <= -half_turn) {
        radians = math_rounding::arithmetic(radians, full_turn, '+', fpsr);
    }
    return {radians, fpsr, true};
}

}  // namespace gt403::AngleNormalizeModel
