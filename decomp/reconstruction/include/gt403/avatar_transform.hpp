#pragma once
#include <array>
#include <cmath>

namespace gt403 {
// Column-major observed storage, not a native ABI/class-layout declaration.
struct AvatarTransformModel {
    using Mat3 = std::array<float, 9>;
    using Vec2 = std::array<float, 2>;
    static Mat3 GetWorldTransform(const Mat3& local, const Mat3& parent) noexcept {
        Mat3 result{};
        for (unsigned col = 0; col < 3; ++col)
            for (unsigned row = 0; row < 3; ++row) {
                const float p0 = parent[row] * local[col * 3];
                const float p1 = parent[3 + row] * local[col * 3 + 1];
                const float p2 = parent[6 + row] * local[col * 3 + 2];
                result[col * 3 + row] = (p0 + p1) + p2;
            }
        return result;
    }
    static Vec2 GetLocalScale(const Vec2& first, const Vec2& second) noexcept {
        auto length = [](const Vec2& v) {
            const float xx = v[0] * v[0];
            const float yy = v[1] * v[1];
            return std::sqrt(xx + yy);
        };
        return {length(first), length(second)};
    }
};
}
