#pragma once
#include <cstdint>
#include <stdexcept>

namespace gt403::ImageReferenceModel {
// An opaque address in a validated load image, not an invoked pointer.
inline std::uint64_t address(std::uint64_t image_bias,std::uint64_t target_va){
    if(target_va>UINT64_MAX-image_bias)throw std::overflow_error("address");
    return image_bias+target_va;
}
// Raw scalar bits from a proved immutable or explicitly bound object field.
inline std::uint64_t scalar(std::uint64_t value,unsigned width){
    if(width!=8&&width!=16&&width!=32&&width!=64)throw std::invalid_argument("width");
    return width==64?value:value&((std::uint64_t{1}<<width)-1);
}
}
