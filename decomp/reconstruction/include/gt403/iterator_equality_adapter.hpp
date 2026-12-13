#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::IteratorEqualityAdapter {
using U=std::uint64_t;
struct Result { U value; std::array<U,3> event; };
// Predicate semantics are supplied separately; this models forwarding only.
template<class Eq> Result Compare(U element,U key,Eq eq){
    const U result=eq(element,key)?1:0;
    return {result,{element,key,result}};
}
}
