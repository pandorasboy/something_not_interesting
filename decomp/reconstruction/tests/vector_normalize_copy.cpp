#include "gt403/vector_normalize_copy.hpp"
#include <cmath>
#include <iostream>
using gt403::geometry::VectorNormalizeCopyModel;
#define CHECK(x) do { if(!(x)){std::cerr<<"line "<<__LINE__<<": "<<#x<<"\n";return 1;} } while(0)

int main() {
    bool ix=false;
    const auto f=VectorNormalizeCopyModel<float>::normalize({3.0f,4.0f},ix);
    CHECK(std::abs(f.x-0.6f)<1e-6f&&std::abs(f.y-0.8f)<1e-6f);
    const auto d=VectorNormalizeCopyModel<double>::normalize({-3.0,4.0},ix);
    CHECK(std::abs(d.x+0.6)<1e-12&&std::abs(d.y-0.8)<1e-12);
    const auto z=VectorNormalizeCopyModel<float>::normalize({-0.0f,0.0f},ix);
    CHECK(std::signbit(z.x)&&!std::signbit(z.y));
    std::cout<<"vector normalize-copy semantic unit tests passed\n";
    return 0;
}
