#include "gt403/vector_byte_range.hpp"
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
    std::uint64_t va,dest;
    unsigned seed,n,offset;
    std::string a,b,c,d,e;
    while (in>>va>>seed>>n>>offset>>dest>>a>>b>>c>>d>>e) {
        if ((va!=0x160f46c && va!=0x16132f4 && va!=0x16269b4) || seed>=16 || n>31 ||
            !seen.emplace(va,seed).second) return 3;
        auto obj=bytes(a), storage=bytes(c);
        const auto source=bytes(b);
        gt403::ByteVectorRange::apply(obj,source,offset,n,storage,0xa00100,dest);
        if (obj!=bytes(d) || storage!=bytes(e)) {
            std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<std::dec<<seed<<"\n";
            return 1;
        }
    }
    if (!in.eof() || seen.size()!=48) return 4;
    std::cout<<"48 native/compiled byte-vector range comparisons passed\n";
}
