#include "gt403/vector_small_integer_normalize.hpp"
#include <cstdint>
#include <iostream>
using gt403::geometry::Vector2Value;
using gt403::geometry::VectorSmallIntegerNormalizeModel;
#define CHECK(x) do { if(!(x)){std::cerr<<"line "<<__LINE__<<": "<<#x<<"\n";return 1;} } while(0)

int main() {
    bool ix=false;
    const auto u8=VectorSmallIntegerNormalizeModel<std::uint8_t>::normalize({5U,0U},ix);
    CHECK(u8.x==1U&&u8.y==0U);
    const auto i16=VectorSmallIntegerNormalizeModel<std::int16_t>::normalize({-5,0},ix);
    CHECK(i16.x==-1&&i16.y==0);
    const auto u16=VectorSmallIntegerNormalizeModel<std::uint16_t>::normalize({3U,4U},ix);
    CHECK(u16.x==0U&&u16.y==0U);
    const auto zero=VectorSmallIntegerNormalizeModel<std::uint8_t>::normalize({0U,0U},ix);
    CHECK(zero.x==0U&&zero.y==0U);

    bool rejected=false;
    try {
        (void)VectorSmallIntegerNormalizeModel<std::int16_t>::normalize({32767,32767},ix);
    } catch(const std::runtime_error&) { rejected=true; }
    CHECK(rejected);
    std::cout<<"vector small integer normalize semantic unit tests passed\n";
    return 0;
}
