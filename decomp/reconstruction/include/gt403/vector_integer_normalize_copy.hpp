#pragma once
#include "gt403/vector_geometry.hpp"
#include <cfenv>
#include <cmath>
#include <cstdint>
#include <stdexcept>
#include <type_traits>

namespace gt403::geometry {

template<class T>
struct VectorIntegerNormalizeCopyModel {
    // Both native char overloads interpret byte lanes as unsigned.
    static_assert(std::is_same_v<T, std::uint8_t> || std::is_same_v<T, std::uint16_t> ||
                  std::is_same_v<T, std::int16_t> || std::is_same_v<T, std::uint32_t> ||
                  std::is_same_v<T, std::int32_t>);

    static Vector2Value<T> normalize(const Vector2Value<T>& source, bool& inexact) {
        // Unsigned arithmetic preserves the low 32 bits of both squares and their sum.
        const auto x = static_cast<std::uint32_t>(source.x);
        const auto y = static_cast<std::uint32_t>(source.y);
        const std::uint32_t sum = x * x + y * y;
        if constexpr (!std::is_same_v<T, std::uint32_t>) {
            if (sum >= 0x80000000U)
                throw std::domain_error("integer vector normalize would enter the native NaN fallback");
        }
        if (std::fegetround() != FE_TONEAREST || std::feclearexcept(FE_ALL_EXCEPT) != 0)
            throw std::runtime_error("unsupported host FP environment");

        volatile std::uint32_t input = sum;
        volatile float single = static_cast<float>(input);
        volatile double root = std::sqrt(static_cast<double>(single));
        volatile double biased = root + 0.5;
        const int flags = std::fetestexcept(FE_ALL_EXCEPT);
        if (flags & ~FE_INEXACT)
            throw std::runtime_error("unexpected integer normalize FP exception");

        const double magnitude = biased;
        const auto divisor = static_cast<std::int32_t>(magnitude);
        inexact = inexact || (flags & FE_INEXACT) != 0 || magnitude != static_cast<double>(divisor);
        if (divisor == 0)
            return source;

        using Quotient = std::conditional_t<std::is_signed_v<T>, std::int32_t, std::uint32_t>;
        const auto length = static_cast<Quotient>(divisor);
        return {static_cast<T>(static_cast<Quotient>(source.x) / length),
                static_cast<T>(static_cast<Quotient>(source.y) / length)};
    }
};

} // namespace gt403::geometry
