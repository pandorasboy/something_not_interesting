#include "gt403/vector_normalize_copy.hpp"
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
using gt403::geometry::Vector2Value;
using gt403::geometry::VectorNormalizeCopyModel;

template<class T> T from_bits(std::uint64_t word) {
    using U=std::conditional_t<sizeof(T)==4,std::uint32_t,std::uint64_t>;
    const U bits=static_cast<U>(word);
    T value{};std::memcpy(&value,&bits,sizeof(value));return value;
}
template<class T> std::uint64_t to_bits(T value) {
    using U=std::conditional_t<sizeof(T)==4,std::uint32_t,std::uint64_t>;
    U bits{};std::memcpy(&bits,&value,sizeof(value));return static_cast<std::uint64_t>(bits);
}
template<class T> bool run_case(std::uint64_t a0,std::uint64_t a1,
                                std::uint64_t expected0,std::uint64_t expected1) {
    const Vector2Value<T> input{from_bits<T>(a0),from_bits<T>(a1)};
    bool inexact=false;
    const auto actual=VectorNormalizeCopyModel<T>::normalize(input,inexact);
    return to_bits(actual.x)==expected0&&to_bits(actual.y)==expected1;
}

int main(int argc,char** argv) {
    if(argc!=2) { std::cerr<<"usage: vector_normalize_copy_native fixtures.tsv\n";return 2; }
    std::ifstream input(argv[1]);
    if(!input) { std::cerr<<"cannot open normalize-copy fixture file\n";return 2; }
    std::string line;
    const std::string header="elf_va\twidth\tseed\ta0\ta1\texpected0\texpected1\tinitial_fpsr\texpected_fpsr\tfpsr_checked";
    if(!std::getline(input,line)||line!=header) {
        std::cerr<<"invalid normalize-copy fixture header\n";return 2;
    }
    std::size_t cases=0;
    while(std::getline(input,line)) {
        if(line.empty())continue;
        std::istringstream row(line);
        std::string va,a0s,a1s,e0s,e1s,initials,fpsrs;
        unsigned width=0,seed=0,fpsr_checked=0;
        if(!(row>>va>>width>>seed>>a0s>>a1s>>e0s>>e1s>>initials>>fpsrs>>fpsr_checked)) {
            std::cerr<<"malformed normalize-copy fixture row "<<cases+1<<"\n";return 2;
        }
        const auto a0=std::stoull(a0s,nullptr,16),a1=std::stoull(a1s,nullptr,16);
        const auto e0=std::stoull(e0s,nullptr,16),e1=std::stoull(e1s,nullptr,16);
        bool ok=false;
        if(width==32)ok=run_case<float>(a0,a1,e0,e1);
        else if(width==64)ok=run_case<double>(a0,a1,e0,e1);
        if(!ok) {
            std::cerr<<"native/compiled normalize-copy mismatch at "<<va<<" case "<<seed<<"\n";
            return 1;
        }
        ++cases;
    }
    if(cases!=32) { std::cerr<<"expected 32 normalize-copy cases, got "<<cases<<"\n";return 2; }
    std::cout<<cases<<" direct native/compiled C++ normalize-copy cases passed\n";
    return 0;
}
