#pragma once
#include "gt403/vector_normalize.hpp"
#include <type_traits>

namespace gt403::geometry {

// Value-level semantic model for the const-source normalize overloads.
// The original routines write through an ABI-provided result pointer; that
// ABI is intentionally not reproduced here.
template<class T>
struct VectorNormalizeCopyModel {
    static_assert(std::is_same_v<T,float> || std::is_same_v<T,double>);
    static Vector2Value<T> normalize(const Vector2Value<T>& input,bool& inexact) {
        return VectorNormalizeModel<T>::normalize(input,inexact);
    }
};

} // namespace gt403::geometry
