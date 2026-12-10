#include "gt403/vector_geometry.hpp"
#include <cmath>
#include <iostream>
#include <limits>
using gt403::geometry::VectorGeometryModel;
#define CHECK(x) do { if(!(x)){std::cerr<<"line "<<__LINE__<<": "<<#x<<"\n";return 1;} } while(0)

int main() {
    using D=VectorGeometryModel<double>;
    using F=VectorGeometryModel<float>;
    bool ix=false;

    const auto rounded=D::round({1.5,-1.5},ix);
    CHECK(rounded.x==2.0&&rounded.y==-1.0);
    D::Vec2 inplace{2.5,-2.5};
    D::round_in_place(inplace,ix);
    CHECK(inplace.x==3.0&&inplace.y==-2.0);

    ix=false;
    CHECK(D::length({3.0,4.0},ix)==5.0);
    CHECK(!ix);
    CHECK(F::length({3.0f,4.0f},ix)==5.0f);
    ix=false;
    CHECK(D::distance({0.0,0.0},{3.0,4.0},ix)==5.0);
    CHECK(!ix);
    CHECK(F::distance({3.0f,4.0f},{0.0f,0.0f},ix)==5.0f);

    ix=false;
    const auto converted=F::from_double_point({0.1,-2.5},ix);
    CHECK(converted.x==static_cast<float>(0.1));
    CHECK(converted.y==-2.5f);
    CHECK(ix);

    bool rejected=false;
    try { (void)D::length({std::numeric_limits<double>::infinity(),1.0},ix); }
    catch(const std::runtime_error&) { rejected=true; }
    CHECK(rejected);

    rejected=false;
    try { (void)D::round({std::numeric_limits<double>::infinity(),0.0},ix); }
    catch(const std::runtime_error&) { rejected=true; }
    CHECK(rejected);

    std::cout<<"vector geometry semantic unit tests passed\n";
    return 0;
}
