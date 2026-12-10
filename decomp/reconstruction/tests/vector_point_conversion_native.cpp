#include "gt403/vector_point_conversion.hpp"
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <type_traits>
using gt403::geometry::VectorPointConversionModel;
using gt403::geometry::Vector2Value;

template<class T> T from_bits(std::uint64_t word) {
    using U=std::conditional_t<sizeof(T)==4,std::uint32_t,std::uint64_t>;
    const U bits=static_cast<U>(word);
    T value{};std::memcpy(&value,&bits,sizeof(value));return value;
}
template<class T> std::uint64_t to_bits(T value) {
    using U=std::make_unsigned_t<T>;
    return static_cast<std::uint64_t>(static_cast<U>(value));
}

template<class Out,class In> bool run_case(std::uint64_t a0,std::uint64_t a1,
                                            std::uint64_t expected0,std::uint64_t expected1) {
    const Vector2Value<In> source{from_bits<In>(a0),from_bits<In>(a1)};
    bool inexact=false;
    const auto result=VectorPointConversionModel<Out,In>::convert(source,inexact);
    return to_bits(result.x)==expected0&&to_bits(result.y)==expected1;
}

int main(int argc,char** argv) {
    if(argc!=2) { std::cerr<<"usage: vector_point_conversion_native fixtures.tsv\n";return 2; }
    std::ifstream input(argv[1]);
    if(!input) { std::cerr<<"cannot open point-conversion fixture file\n";return 2; }
    std::string line;
    const std::string header="elf_va\tkind\tinput_width\toutput_width\tseed\ta0\ta1\texpected0\texpected1\tw8_expected\tinitial_fpsr\texpected_fpsr";
    if(!std::getline(input,line)||line!=header) {
        std::cerr<<"invalid point-conversion fixture header\n";return 2;
    }
    std::size_t cases=0;
    while(std::getline(input,line)) {
        if(line.empty())continue;
        std::istringstream row(line);
        std::string va,kind,a0s,a1s,e0s,e1s,w8s,initials,expecteds;
        unsigned input_width=0,output_width=0,seed=0;
        if(!(row>>va>>kind>>input_width>>output_width>>seed>>a0s>>a1s>>e0s>>e1s>>w8s>>initials>>expecteds)) {
            std::cerr<<"malformed point-conversion fixture row "<<cases+1<<"\n";return 2;
        }
        const auto a0=std::stoull(a0s,nullptr,16),a1=std::stoull(a1s,nullptr,16);
        const auto expected0=std::stoull(e0s,nullptr,16),expected1=std::stoull(e1s,nullptr,16);
        bool ok=false;
        if(input_width==32&&output_width==32) {
            if(kind=="i32")ok=run_case<std::int32_t,float>(a0,a1,expected0,expected1);
            else if(kind=="u32")ok=run_case<std::uint32_t,float>(a0,a1,expected0,expected1);
        } else if(input_width==64&&output_width==32) {
            if(kind=="i32")ok=run_case<std::int32_t,double>(a0,a1,expected0,expected1);
            else if(kind=="u32")ok=run_case<std::uint32_t,double>(a0,a1,expected0,expected1);
        } else if(input_width==32&&output_width==16) {
            if(kind=="i16")ok=run_case<std::int16_t,float>(a0,a1,expected0,expected1);
            else if(kind=="u16")ok=run_case<std::uint16_t,float>(a0,a1,expected0,expected1);
        } else if(input_width==64&&output_width==16) {
            if(kind=="i16")ok=run_case<std::int16_t,double>(a0,a1,expected0,expected1);
            else if(kind=="u16")ok=run_case<std::uint16_t,double>(a0,a1,expected0,expected1);
        } else if(input_width==32&&output_width==8) {
            if(kind=="i8")ok=run_case<std::int8_t,float>(a0,a1,expected0,expected1);
            else if(kind=="u8")ok=run_case<std::uint8_t,float>(a0,a1,expected0,expected1);
        } else if(input_width==64&&output_width==8) {
            if(kind=="i8")ok=run_case<std::int8_t,double>(a0,a1,expected0,expected1);
            else if(kind=="u8")ok=run_case<std::uint8_t,double>(a0,a1,expected0,expected1);
        }
        if(!ok) {
            std::cerr<<"native/compiled point conversion mismatch at "<<va<<" case "<<seed<<"\n";
            return 1;
        }
        ++cases;
    }
    if(cases!=192) { std::cerr<<"expected 192 point-conversion cases, got "<<cases<<"\n";return 2; }
    std::cout<<cases<<" direct native/compiled C++ point conversion cases passed\n";
    return 0;
}
