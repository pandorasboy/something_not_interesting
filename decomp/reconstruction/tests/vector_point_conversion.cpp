#include "gt403/vector_point_conversion.hpp"
#include <cstdint>
#include <iostream>
#include <limits>
using gt403::geometry::VectorPointConversionModel;
#define CHECK(x) do { if(!(x)){std::cerr<<"line "<<__LINE__<<": "<<#x<<"\n";return 1;} } while(0)

int main() {
    bool ix=false;
    const auto signed32=VectorPointConversionModel<std::int32_t,float>::convert({1.5f,-1.5f},ix);
    CHECK(signed32.x==2&&signed32.y==-1);

    ix=false;
    const auto unsigned32=VectorPointConversionModel<std::uint32_t,double>::convert({1.5,2.5},ix);
    CHECK(unsigned32.x==2U&&unsigned32.y==3U);

    ix=false;
    const auto signed16=VectorPointConversionModel<std::int16_t,double>::convert({100.25,-100.25},ix);
    CHECK(signed16.x==100&&signed16.y==-100);

    ix=false;
    const auto unsigned8=VectorPointConversionModel<std::uint8_t,float>::convert({200.25f,254.1f},ix);
    CHECK(unsigned8.x==200U&&unsigned8.y==254U);

    bool rejected=false;
    try { (void)VectorPointConversionModel<std::int8_t,float>::convert({200.0f,0.0f},ix); }
    catch(const std::runtime_error&) { rejected=true; }
    CHECK(rejected);

    rejected=false;
    try { (void)VectorPointConversionModel<std::uint8_t,double>::convert({-1.0,0.0},ix); }
    catch(const std::runtime_error&) { rejected=true; }
    CHECK(rejected);

    std::cout<<"vector point conversion semantic unit tests passed\n";
    return 0;
}
