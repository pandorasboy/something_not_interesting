#include "gt403/vector_integer_geometry.hpp"
#include <cstdint>
#include <iostream>
#include <stdexcept>
using gt403::geometry::Vector2Value;
using gt403::geometry::VectorIntegerGeometryModel;
#define CHECK(x) do { if(!(x)){std::cerr<<"line "<<__LINE__<<": "<<#x<<"\n";return 1;} } while(0)

int main() {
    bool ix=false;
    CHECK(VectorIntegerGeometryModel<std::int32_t>::length({3,4},ix)==5);
    CHECK(VectorIntegerGeometryModel<std::uint32_t>::length({3U,4U},ix)==5);
    CHECK(VectorIntegerGeometryModel<std::int16_t>::length({-3,4},ix)==5);
    CHECK(VectorIntegerGeometryModel<std::uint16_t>::length({3U,4U},ix)==5);
    CHECK(VectorIntegerGeometryModel<std::uint8_t>::length({3U,4U},ix)==5);
    CHECK(VectorIntegerGeometryModel<std::uint8_t>::length({255U,0U},ix)==255);

    bool rejected=false;
    try { (void)VectorIntegerGeometryModel<std::int32_t>::length({46340,46340},ix); }
    catch(const std::runtime_error&) { rejected=true; }
    CHECK(rejected);
    rejected=false;
    try { (void)VectorIntegerGeometryModel<std::uint32_t>::length({50000U,0U},ix); }
    catch(const std::runtime_error&) { rejected=true; }
    CHECK(rejected);

    std::cout<<"vector integer geometry semantic unit tests passed\n";
    return 0;
}
