#include "gt403/vector_byte_fill.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <utility>
#include <vector>

static std::vector<std::uint8_t> bytes(const std::string& s) {
    if (s.size()%2) throw std::runtime_error("odd hex");
    std::vector<std::uint8_t> v;
    for (std::size_t i=0;i<s.size();i+=2)
        v.push_back(static_cast<std::uint8_t>(std::stoul(s.substr(i,2),nullptr,16)));
    return v;
}
int main(int argc,char** argv) {
    if (argc!=2) return 2;
    std::ifstream in(argv[1]);
    if (!in) return 2;
    std::set<std::pair<std::uint64_t,unsigned>> seen;
    std::uint64_t va;
    unsigned seed,n,value;
    std::string a,b,c,d;
    while (in>>va>>seed>>n>>value>>a>>b>>c>>d) {
        if ((va!=0x15badb0 && va!=0x15c334c) || seed>=16 || n>31 || value>255 ||
            !seen.emplace(va,seed).second) return 3;
        auto obj=bytes(a), storage=bytes(b);
        gt403::ByteVectorFill::apply(obj,storage,0xa00100,n,static_cast<std::uint8_t>(value));
        if (obj!=bytes(c) || storage!=bytes(d)) {
            std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<std::dec<<seed<<"\n";
            return 1;
        }
    }
    if (!in.eof() || seen.size()!=32) return 4;
    std::cout<<"32 native/compiled byte-vector fill comparisons passed\n";
}
