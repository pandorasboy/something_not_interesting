#include "gt403/vector_arithmetic.hpp"
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

using gt403::geometry::VectorArithmeticModel;

template<class T> T from_bits(std::uint64_t word) {
    using U=std::conditional_t<sizeof(T)==4,std::uint32_t,std::uint64_t>;
    const U bits=static_cast<U>(word);
    T value{};std::memcpy(&value,&bits,sizeof(value));return value;
}
template<class T> std::uint64_t to_bits(T value) {
    using U=std::conditional_t<sizeof(T)==4,std::uint32_t,std::uint64_t>;
    U bits{};std::memcpy(&bits,&value,sizeof(value));return bits;
}

template<class T> bool run_case(const std::string& operation,std::uint64_t a0,std::uint64_t a1,
                                std::uint64_t b0,std::uint64_t b1,std::uint64_t expected0,
                                std::uint64_t expected1,std::uint32_t initial_fpsr,
                                std::uint32_t expected_fpsr) {
    using Model=VectorArithmeticModel<T>;
    typename Model::Vec2 a{from_bits<T>(a0),from_bits<T>(a1)};
    const typename Model::Vec2 b{from_bits<T>(b0),from_bits<T>(b1)};
    bool inexact=(initial_fpsr&16U)!=0;
    std::uint64_t actual0=0,actual1=0;
    if(operation=="dot") {
        actual0=to_bits(Model::dot(a,b,inexact));
    } else if(operation=="multiply") {
        const auto result=Model::componentwise_multiply(a,b,inexact);
        actual0=to_bits(result.x);actual1=to_bits(result.y);
    } else if(operation=="multiply_assign") {
        auto& result=Model::multiply_assign(a,b,inexact);
        if(&result!=&a)return false;
        actual0=to_bits(a.x);actual1=to_bits(a.y);
    } else return false;
    const auto actual_fpsr=inexact?16U:0U;
    return actual0==expected0 && actual1==expected1 && actual_fpsr==(expected_fpsr&16U);
}

int main(int argc,char** argv) {
    if(argc!=2) { std::cerr<<"usage: vector_arithmetic_native fixtures.tsv\n";return 2; }
    std::ifstream input(argv[1]);
    if(!input) { std::cerr<<"cannot open native fixture file\n";return 2; }
    std::string line;
    if(!std::getline(input,line)||line!="elf_va\toperation\twidth\tseed\ta0\ta1\tb0\tb1\texpected0\texpected1\tinitial_fpsr\texpected_fpsr") {
        std::cerr<<"invalid vector arithmetic fixture header\n";return 2;
    }
    std::size_t cases=0;
    while(std::getline(input,line)) {
        if(line.empty())continue;
        std::istringstream row(line);
        std::string va,operation,a0s,a1s,b0s,b1s,e0s,e1s,initials,expecteds;
        unsigned width=0,seed=0;
        if(!(row>>va>>operation>>width>>seed>>a0s>>a1s>>b0s>>b1s>>e0s>>e1s>>initials>>expecteds)) {
            std::cerr<<"malformed fixture row "<<cases+1<<"\n";return 2;
        }
        const auto a0=std::stoull(a0s,nullptr,16),a1=std::stoull(a1s,nullptr,16);
        const auto b0=std::stoull(b0s,nullptr,16),b1=std::stoull(b1s,nullptr,16);
        const auto expected0=std::stoull(e0s,nullptr,16),expected1=std::stoull(e1s,nullptr,16);
        const auto initial_fpsr=static_cast<std::uint32_t>(std::stoul(initials,nullptr,16));
        const auto expected_fpsr=static_cast<std::uint32_t>(std::stoul(expecteds,nullptr,16));
        const bool ok=width==32
            ?run_case<float>(operation,a0,a1,b0,b1,expected0,expected1,initial_fpsr,expected_fpsr)
            :width==64
                ?run_case<double>(operation,a0,a1,b0,b1,expected0,expected1,initial_fpsr,expected_fpsr)
                :false;
        if(!ok) {
            std::cerr<<"native/compiled vector arithmetic mismatch at "<<va<<" case "<<seed<<"\n";
            return 1;
        }
        ++cases;
    }
    if(!cases) { std::cerr<<"empty vector arithmetic fixture set\n";return 2; }
    std::cout<<cases<<" direct native/compiled C++ vector arithmetic cases passed\n";
    return 0;
}
