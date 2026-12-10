#include "gt403/vector_normalize.hpp"
#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
using gt403::geometry::Vector2Value;
using gt403::geometry::VectorNormalizeModel;
#define CHECK(x) do { if(!(x)){std::cerr<<"line "<<__LINE__<<": "<<#x<<"\n";return 1;} } while(0)

int main() {
    bool ix=false;
    const auto f=VectorNormalizeModel<float>::normalize({3.0f,4.0f},ix);
    CHECK(std::abs(f.x-0.6f)<1e-6f && std::abs(f.y-0.8f)<1e-6f);
    const auto d=VectorNormalizeModel<double>::normalize({3.0,-4.0},ix);
    CHECK(std::abs(d.x-0.6)<1e-12 && std::abs(d.y+0.8)<1e-12);
    const auto z=VectorNormalizeModel<float>::normalize({-0.0f,0.0f},ix);
    CHECK(std::signbit(z.x) && !std::signbit(z.y));

    bool rejected=false;
    try {
        (void)VectorNormalizeModel<double>::normalize(
            {std::numeric_limits<double>::infinity(),0.0},ix);
    } catch(const std::runtime_error&) { rejected=true; }
    CHECK(rejected);
    std::cout<<"vector normalize semantic unit tests passed\n";
    return 0;
}
