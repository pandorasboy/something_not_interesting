#include "gt403/vector_integer_geometry.hpp"
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <type_traits>
using gt403::geometry::Vector2Value;
using gt403::geometry::VectorIntegerGeometryModel;

template<class T> T from_bits(std::uint64_t word) {
    using U=std::make_unsigned_t<T>;
    const U bits=static_cast<U>(word);
    T value{};std::memcpy(&value,&bits,sizeof(value));return value;
}

template<class T> bool run_case(std::uint64_t a0,std::uint64_t a1,std::uint32_t expected) {
    const Vector2Value<T> input{from_bits<T>(a0),from_bits<T>(a1)};
    bool inexact=false;
    const auto actual=VectorIntegerGeometryModel<T>::length(input,inexact);
    return actual==static_cast<std::int32_t>(expected);
}

int main(int argc,char** argv) {
    if(argc!=2) { std::cerr<<"usage: vector_integer_length_native fixtures.tsv\n";return 2; }
    std::ifstream input(argv[1]);
    if(!input) { std::cerr<<"cannot open integer geometry fixture file\n";return 2; }
    std::string line;
    const std::string header="elf_va\tkind\tseed\ta0\ta1\texpected\tinitial_fpsr\texpected_fpsr\tfpsr_checked";
    if(!std::getline(input,line)||line!=header) {
        std::cerr<<"invalid integer geometry fixture header\n";return 2;
    }
    std::size_t cases=0;
    while(std::getline(input,line)) {
        if(line.empty())continue;
        std::istringstream row(line);
        std::string va,kind,a0s,a1s,expecteds,initials,fpsrs;
        unsigned seed=0,fpsr_checked=0;
        if(!(row>>va>>kind>>seed>>a0s>>a1s>>expecteds>>initials>>fpsrs>>fpsr_checked)) {
            std::cerr<<"malformed integer geometry fixture row "<<cases+1<<"\n";return 2;
        }
        const auto a0=std::stoull(a0s,nullptr,16),a1=std::stoull(a1s,nullptr,16);
        const auto expected=static_cast<std::uint32_t>(std::stoul(expecteds,nullptr,16));
        bool ok=false;
        if(kind=="i32")ok=run_case<std::int32_t>(a0,a1,expected);
        else if(kind=="u32")ok=run_case<std::uint32_t>(a0,a1,expected);
        else if(kind=="i16")ok=run_case<std::int16_t>(a0,a1,expected);
        else if(kind=="u16")ok=run_case<std::uint16_t>(a0,a1,expected);
        else if(kind=="u8")ok=run_case<std::uint8_t>(a0,a1,expected);
        if(!ok) {
            std::cerr<<"native/compiled integer geometry mismatch at "<<va<<" case "<<seed<<"\n";
            return 1;
        }
        ++cases;
    }
    if(cases!=96) { std::cerr<<"expected 96 integer geometry cases, got "<<cases<<"\n";return 2; }
    std::cout<<cases<<" direct native/compiled C++ integer geometry cases passed\n";
    return 0;
}
