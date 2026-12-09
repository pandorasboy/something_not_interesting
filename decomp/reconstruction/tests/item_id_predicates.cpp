#include "gt403/item_id_predicates.hpp"
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
using gt403::items::ItemIdPredicates;
struct Entry {std::uint64_t va;bool (*test)(std::uint32_t) noexcept;};
static const Entry entries[]={
#include "item-predicates.inc"
};
static constexpr std::uint32_t extra[]={0x10000,0x10001,0x7ffffffe,0x7fffffff,0x80000000,0x80000001,0xfffffffe,0xffffffff,0xffff0000,0x12345678};
int main(int argc,char** argv) {
    if(argc!=2)return 1;
    try {
        std::ifstream f(argv[1]);
        std::string tag,bits;
        if(!(f>>tag)||tag!="gt403-item-predicates-v1")throw std::runtime_error("invalid schema");
        f>>std::hex;
        std::uint64_t count=0;
        for(const auto& entry:entries) {
            std::uint64_t va=0;
            if(!(f>>va>>bits)||va!=entry.va||bits.size()!=65536+std::size(extra))throw std::runtime_error("invalid entry");
            for(std::size_t i=0;i<bits.size();++i) {
                const auto input=i<65536?static_cast<std::uint32_t>(i):extra[i-65536];
                if((bits[i]!='0'&&bits[i]!='1')||entry.test(input)!=(bits[i]=='1')) {
                    std::cerr<<std::hex<<va<<" input "<<input<<": native mismatch\n";
                    return 1;
                }
                ++count;
            }
        }
        std::uint64_t expected=0;
        if(!(f>>tag>>expected)||tag!="end"||expected!=count||f>>tag)throw std::runtime_error("fixture count or trailing data");
        std::cout<<std::dec<<count<<" compiled item-ID semantic/native cases passed\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
