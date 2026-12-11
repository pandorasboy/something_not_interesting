#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
namespace gt403::ScrollbarGetterModel {
using U=std::uint64_t;
using Input=std::array<U,8>;
using Result=std::array<U,2>;
inline float fval(U u){std::uint32_t w=static_cast<std::uint32_t>(u);float f;std::memcpy(&f,&w,4);return f;}
inline U fbits(float f){std::uint32_t w;std::memcpy(&w,&f,4);return w;}
inline Result GetPosition(const Input& v){return v[0]?Result{v[2],v[3]}:Result{v[6],v[7]};}
inline Result GetSize(const Input& v){return v[0]?Result{fbits(fval(v[4])-fval(v[2])),fbits(fval(v[5])-fval(v[3]))}:Result{v[6],v[7]};}
inline Result Evaluate(U kind,const Input& v){if(v[0]>1||v[1]>1||kind>1)throw std::invalid_argument("unsupported receiver");return kind?GetSize(v):GetPosition(v);}
}
