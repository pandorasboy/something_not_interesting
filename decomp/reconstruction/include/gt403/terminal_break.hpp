#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::TerminalBreakModel {
using U=std::uint64_t;
using State=std::array<U,100>;
// This is an explicit stop at exception delivery, not an emulated handler
// or a C++ return from the original function. PC names the faulting word.
enum class Outcome : U { breakpoint=1 };
struct Result { State state; Outcome outcome; U immediate; };
inline Result Execute(State state,std::uint32_t word){
    if((word&0xffe0001fu)!=0xd4200000u)
        throw std::invalid_argument("not an AArch64 BRK");
    return {state,Outcome::breakpoint,(word>>5)&0xffffu};
}
}
