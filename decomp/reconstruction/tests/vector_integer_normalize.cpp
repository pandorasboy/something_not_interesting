#include "gt403/vector_integer_normalize.hpp"
#include <cstdint>
#include <iostream>
using gt403::geometry::Vector2Value;
using gt403::geometry::VectorIntegerNormalizeModel;
#define CHECK(x) do { if(!(x)){std::cerr<<"line "<<__LINE__<<": "<<#x<<"\n";return 1;} } while(0)

int main() {
    bool ix=false;
    const auto signed_axis=VectorIntegerNormalizeModel<std::int32_t>::normalize({-5,0},ix);
    CHECK(signed_axis.x==-1&&signed_axis.y==0);
    const auto unsigned_axis=VectorIntegerNormalizeModel<std::uint32_t>::normalize({5U,0U},ix);
    CHECK(unsigned_axis.x==1U&&unsigned_axis.y==0U);
    const auto signed_diagonal=VectorIntegerNormalizeModel<std::int32_t>::normalize({3,4},ix);
    CHECK(signed_diagonal.x==0&&signed_diagonal.y==0);
    const auto zero=VectorIntegerNormalizeModel<std::uint32_t>::normalize({0U,0U},ix);
    CHECK(zero.x==0U&&zero.y==0U);

    bool rejected=false;
    try {
        (void)VectorIntegerNormalizeModel<std::int32_t>::normalize({46340,46340},ix);
    } catch(const std::runtime_error&) { rejected=true; }
    CHECK(rejected);
    std::cout<<"vector integer normalize semantic unit tests passed\n";
    return 0;
}
