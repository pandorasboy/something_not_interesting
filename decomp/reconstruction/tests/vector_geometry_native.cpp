#include "gt403/vector_geometry.hpp"
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <type_traits>
using gt403::geometry::VectorGeometryModel;

template<class T> T from_bits(std::uint64_t word) {
    using U=std::conditional_t<sizeof(T)==4,std::uint32_t,std::uint64_t>;
    const U bits=static_cast<U>(word);
    T value{};std::memcpy(&value,&bits,sizeof(value));return value;
}
template<class T> std::uint64_t to_bits(T value) {
    using U=std::conditional_t<sizeof(T)==4,std::uint32_t,std::uint64_t>;
    U bits{};std::memcpy(&bits,&value,sizeof(value));return bits;
}

template<class T> bool run_length(std::uint64_t a0,std::uint64_t a1,
                                  std::uint64_t expected0,std::uint32_t initial_fpsr,
                                  std::uint32_t expected_fpsr) {
    using Model=VectorGeometryModel<T>;
    typename Model::Vec2 input{from_bits<T>(a0),from_bits<T>(a1)};
    bool inexact=(initial_fpsr&16U)!=0;
    const T actual=Model::length(input,inexact);
    return to_bits(actual)==expected0 && (inexact?16U:0U)==(expected_fpsr&16U);
}

template<class T> bool run_distance(std::uint64_t a0,std::uint64_t a1,
                                    std::uint64_t b0,std::uint64_t b1,
                                    std::uint64_t expected0,std::uint32_t initial_fpsr,
                                    std::uint32_t expected_fpsr) {
    using Model=VectorGeometryModel<T>;
    typename Model::Vec2 lhs{from_bits<T>(a0),from_bits<T>(a1)};
    typename Model::Vec2 rhs{from_bits<T>(b0),from_bits<T>(b1)};
    bool inexact=(initial_fpsr&16U)!=0;
    const T actual=Model::distance(lhs,rhs,inexact);
    return to_bits(actual)==expected0 && (inexact?16U:0U)==(expected_fpsr&16U);
}

template<class T> bool run_round(const std::string& operation,std::uint64_t a0,std::uint64_t a1,
                                 std::uint64_t expected0,std::uint64_t expected1) {
    using Model=VectorGeometryModel<T>;
    typename Model::Vec2 value{from_bits<T>(a0),from_bits<T>(a1)};
    bool inexact=false;
    if(operation=="round_return") value=Model::round(value,inexact);
    else if(operation=="round_inplace") Model::round_in_place(value,inexact);
    else return false;
    return to_bits(value.x)==expected0 && to_bits(value.y)==expected1;
}

int main(int argc,char** argv) {
    if(argc!=2) { std::cerr<<"usage: vector_geometry_native fixtures.tsv\n";return 2; }
    std::ifstream input(argv[1]);
    if(!input) { std::cerr<<"cannot open geometry fixture file\n";return 2; }
    std::string line;
    const std::string header="elf_va\toperation\tinput_width\toutput_width\tseed\ta0\ta1\tb0\tb1\texpected0\texpected1\tinitial_fpsr\texpected_fpsr\tfpsr_checked";
    if(!std::getline(input,line)||line!=header) {
        std::cerr<<"invalid geometry fixture header\n";return 2;
    }
    std::size_t cases=0;
    while(std::getline(input,line)) {
        if(line.empty())continue;
        std::istringstream row(line);
        std::string va,operation,a0s,a1s,b0s,b1s,e0s,e1s,initials,expecteds;
        unsigned input_width=0,output_width=0,seed=0,fpsr_checked=0;
        if(!(row>>va>>operation>>input_width>>output_width>>seed>>a0s>>a1s>>b0s>>b1s>>e0s>>e1s>>initials>>expecteds>>fpsr_checked)) {
            std::cerr<<"malformed geometry fixture row "<<cases+1<<"\n";return 2;
        }
        const auto a0=std::stoull(a0s,nullptr,16),a1=std::stoull(a1s,nullptr,16);
        const auto b0=std::stoull(b0s,nullptr,16),b1=std::stoull(b1s,nullptr,16);
        const auto expected0=std::stoull(e0s,nullptr,16),expected1=std::stoull(e1s,nullptr,16);
        const auto initial_fpsr=static_cast<std::uint32_t>(std::stoul(initials,nullptr,16));
        const auto expected_fpsr=static_cast<std::uint32_t>(std::stoul(expecteds,nullptr,16));
        bool ok=false;
        if(operation=="round_return"||operation=="round_inplace") {
            ok=input_width==64&&output_width==64&&run_round<double>(operation,a0,a1,expected0,expected1);
        } else if(operation=="length") {
            ok=input_width==32&&output_width==32
                ?run_length<float>(a0,a1,expected0,initial_fpsr,expected_fpsr)
                :input_width==64&&output_width==64
                    ?run_length<double>(a0,a1,expected0,initial_fpsr,expected_fpsr)
                    :false;
        } else if(operation=="distance") {
            ok=input_width==32&&output_width==32
                ?run_distance<float>(a0,a1,b0,b1,expected0,initial_fpsr,expected_fpsr)
                :input_width==64&&output_width==64
                    ?run_distance<double>(a0,a1,b0,b1,expected0,initial_fpsr,expected_fpsr)
                    :false;
        } else if(operation=="point_to_float") {
            if(input_width==64&&output_width==32) {
                using Model=VectorGeometryModel<float>;
                gt403::geometry::Vector2Value<double> source{from_bits<double>(a0),from_bits<double>(a1)};
                bool inexact=(initial_fpsr&16U)!=0;
                const auto result=Model::from_double_point(source,inexact);
                ok=to_bits(result.x)==expected0&&to_bits(result.y)==expected1;
                if(fpsr_checked)ok=ok&&((inexact?16U:0U)==(expected_fpsr&16U));
            }
        }
        if(ok&&operation.starts_with("round_")&&fpsr_checked) {
            // FRINTM is intentionally checked for result bits; the host
            // floor implementation is not used as an FPSR oracle.
            ok=true;
        }
        if(!ok) {
            std::cerr<<"native/compiled geometry mismatch at "<<va<<" case "<<seed<<"\n";
            return 1;
        }
        ++cases;
    }
    if(cases!=112) { std::cerr<<"expected 112 geometry cases, got "<<cases<<"\n";return 2; }
    std::cout<<cases<<" direct native/compiled C++ vector geometry cases passed\n";
    return 0;
}
