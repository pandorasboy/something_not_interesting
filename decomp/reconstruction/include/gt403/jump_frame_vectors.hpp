#pragma once
#include <array>
#include <cstdint>
namespace gt403::JumpFrameVectorModel {
using U=std::uint64_t;
struct Result {std::array<U,3> pointers;std::array<U,8> frames;};
inline Result Build(U fresh,const std::array<U,8>& original_literal){
    return {{fresh,fresh+8,fresh+8},original_literal};
}
}
