#pragma once
#include <cstdint>
#include <array>
namespace gt403::JsonIndexModel {
using U=std::uint64_t;
using Result=std::array<U,2>;
inline Result DefaultIndex(U){return {0,0};}
inline Result DefaultKey(){return {0,0};}
inline Result ArrayIndex(U size,U index){return index<size?Result{1,index*16}:Result{0,0};}
inline Result EmptyObjectKey(){return {0,0};}
inline Result DispatchIndex(bool array,U size,U index){return array?ArrayIndex(size,index):DefaultIndex(index);}
inline Result DispatchKey(bool object){return object?EmptyObjectKey():DefaultKey();}
}
