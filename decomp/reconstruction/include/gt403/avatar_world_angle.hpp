#pragma once
#include <cmath>
#include <cstdint>
#include <cstring>
#include <stdexcept>

namespace gt403 {
// Finite nonzero column from observed matrix offsets +4 and +0x10.
// External atan2 result is a synthetic host-math response; no native libm ABI.
struct AvatarWorldAngle {
    static float from_bits(std::uint32_t x) {
        float f;std::memcpy(&f,&x,sizeof(f));return f;
    }
    static std::uint32_t bits(float x) {
        std::uint32_t b;std::memcpy(&b,&x,sizeof(b));return b;
    }
    struct Result { std::uint32_t y,x,angle,degrees; };
    static Result apply(std::uint32_t yb,std::uint32_t xb,std::uint32_t multiplier,
                        std::uint32_t divisor) {
        const float y=from_bits(yb),x=from_bits(xb);
        const float a=from_bits(multiplier),b=from_bits(divisor);
        if (!std::isfinite(y)||!std::isfinite(x)||!std::isfinite(a)||!std::isfinite(b)||b==0)
            throw std::invalid_argument("domain");
        const float yy=y*y,xx=x*x;
        const float length=std::sqrt(yy+xx);
        if (!std::isfinite(length)||length==0) throw std::invalid_argument("length");
        const float yn=y/length,xn=x/length;
        const float angle=static_cast<float>(std::atan2(static_cast<double>(yn),static_cast<double>(xn)));
        const float scaled=angle*a;
        return {bits(yn),bits(xn),bits(angle),bits(scaled/b)};
    }
};
}
