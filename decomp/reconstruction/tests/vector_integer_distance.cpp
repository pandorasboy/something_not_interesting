#include "gt403/vector_integer_distance.hpp"
#include <cstdint>
#include <iostream>
using gt403::geometry::Vector2Value;
using gt403::geometry::VectorIntegerDistanceModel;
#define CHECK(x) do { if(!(x)){std::cerr<<"line "<<__LINE__<<": "<<#x<<"\n";return 1;} } while(0)

int main() {
    bool ix=false;
    CHECK(VectorIntegerDistanceModel<std::int32_t>::distance({3,4},{0,0},ix)==5);
    CHECK(VectorIntegerDistanceModel<std::uint32_t>::distance({3U,4U},{0U,0U},ix)==5U);
    CHECK(VectorIntegerDistanceModel<std::int16_t>::distance({-3,4},{0,0},ix)==5);
    CHECK(VectorIntegerDistanceModel<std::uint16_t>::distance({3U,4U},{1U,1U},ix)==3);
    CHECK(VectorIntegerDistanceModel<std::uint8_t>::distance({255U,0U},{0U,255U},ix)==361);

    bool rejected=false;
    try {
        (void)VectorIntegerDistanceModel<std::uint32_t>::distance({0U,0U},{1U,0U},ix);
    } catch(const std::runtime_error&) { rejected=true; }
    CHECK(rejected);
    std::cout<<"vector integer distance semantic unit tests passed\n";
    return 0;
}
