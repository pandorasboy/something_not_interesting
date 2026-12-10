#include "gt403/vector_integer_distance.hpp"
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <type_traits>
using gt403::geometry::Vector2Value;
using gt403::geometry::VectorIntegerDistanceModel;

template<class T> T from_bits(std::uint64_t word) {
    using U=std::make_unsigned_t<T>;
    const U bits=static_cast<U>(word);
    T value{};std::memcpy(&value,&bits,sizeof(value));return value;
}

template<class T> bool run_case(std::uint64_t a0,std::uint64_t a1,
                                std::uint64_t b0,std::uint64_t b1,
                                std::uint32_t expected) {
    const Vector2Value<T> lhs{from_bits<T>(a0),from_bits<T>(a1)};
    const Vector2Value<T> rhs{from_bits<T>(b0),from_bits<T>(b1)};
    bool inexact=false;
    const auto actual=VectorIntegerDistanceModel<T>::distance(lhs,rhs,inexact);
    return static_cast<std::uint32_t>(actual)==expected;
}

int main(int argc,char** argv) {
    if(argc!=2) { std::cerr<<"usage: vector_integer_distance_native fixtures.tsv\n";return 2; }
    std::ifstream input(argv[1]);
    if(!input) { std::cerr<<"cannot open integer distance fixture file\n";return 2; }
    std::string line;
    const std::string header="elf_va\tkind\tseed\ta0\ta1\tb0\tb1\texpected\tinitial_fpsr\texpected_fpsr\tfpsr_checked";
    if(!std::getline(input,line)||line!=header) {
        std::cerr<<"invalid integer distance fixture header\n";return 2;
    }
    std::size_t cases=0;
    while(std::getline(input,line)) {
        if(line.empty())continue;
        std::istringstream row(line);
        std::string va,kind,a0s,a1s,b0s,b1s,expecteds,initials,fpsrs;
        unsigned seed=0,fpsr_checked=0;
        if(!(row>>va>>kind>>seed>>a0s>>a1s>>b0s>>b1s>>expecteds>>initials>>fpsrs>>fpsr_checked)) {
            std::cerr<<"malformed integer distance fixture row "<<cases+1<<"\n";return 2;
        }
        const auto a0=std::stoull(a0s,nullptr,16),a1=std::stoull(a1s,nullptr,16);
        const auto b0=std::stoull(b0s,nullptr,16),b1=std::stoull(b1s,nullptr,16);
        const auto expected=static_cast<std::uint32_t>(std::stoul(expecteds,nullptr,16));
        bool ok=false;
        if(kind=="i32")ok=run_case<std::int32_t>(a0,a1,b0,b1,expected);
        else if(kind=="u32")ok=run_case<std::uint32_t>(a0,a1,b0,b1,expected);
        else if(kind=="i16")ok=run_case<std::int16_t>(a0,a1,b0,b1,expected);
        else if(kind=="u16")ok=run_case<std::uint16_t>(a0,a1,b0,b1,expected);
        else if(kind=="u8")ok=run_case<std::uint8_t>(a0,a1,b0,b1,expected);
        if(!ok) {
            std::cerr<<"native/compiled integer distance mismatch at "<<va<<" case "<<seed<<"\n";
            return 1;
        }
        ++cases;
    }
    if(cases!=96) { std::cerr<<"expected 96 integer distance cases, got "<<cases<<"\n";return 2; }
    std::cout<<cases<<" direct native/compiled C++ integer distance cases passed\n";
    return 0;
}
