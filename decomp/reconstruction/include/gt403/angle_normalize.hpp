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

inline float narrow(double value, std::uint32_t& fpsr) {
    volatile double source = value;
    math_rounding::begin();
    volatile float narrowed = static_cast<float>(source);
    math_rounding::end(fpsr);
    return math_rounding::guarded<float>(narrowed);
}

inline float remainder(float radians, std::uint32_t& fpsr) {
    constexpr float full_turn = 6.2831855f;
    const double wide_angle = static_cast<double>(radians);
    const double wide_period = static_cast<double>(full_turn);
    return narrow(std::fmod(wide_angle, wide_period), fpsr);
}

inline Result normalize(float radians) {
    constexpr float full_turn = 6.2831855f;
    std::uint32_t fpsr = 0;
    radians = remainder(radians, fpsr);
    const float adjusted = math_rounding::arithmetic(radians, full_turn, '+', fpsr);
    if (radians < 0.0f) radians = adjusted;
    return {radians, fpsr, true};
}

inline Result normalize_180(float radians) {
    constexpr float half_turn = 3.1415927f;
    constexpr float full_turn = 6.2831855f;
    std::uint32_t fpsr = 0;
    radians = remainder(radians, fpsr);
    const float positive_adjustment =
        math_rounding::arithmetic(radians, full_turn, '+', fpsr);
    if (radians < 0.0f) radians = positive_adjustment;
    const float negative_adjustment =
        math_rounding::arithmetic(radians, -full_turn, '+', fpsr);
    if (radians > half_turn) radians = negative_adjustment;
    return {radians, fpsr, true};
}

}  // namespace gt403::AngleNormalizeModel
