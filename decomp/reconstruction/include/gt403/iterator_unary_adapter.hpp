#pragma once
#include <array>
#include <cstdint>
namespace gt403::IteratorUnaryAdapter {
using U=std::uint64_t;
struct Result { U value; std::array<U,3> event; };
// A fixture-supplied typed unary result. This model never invokes
// a native address or implements the underlying predicate.
template<class Eq> Result Apply(U target_label,U element,Eq eq){
    const U result=eq(element)?1:0;
    return {result,{target_label,element,result}};
}
}
