#include "gt403/vector_byte_lifecycle.hpp"
#include <fstream>
#include <iostream>
#include <map>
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
    const std::map<std::uint64_t,unsigned> kinds={{0x1564178,0},{0x156e324,0},{0x156e470,1},
        {0x15c3470,2},{0x16132b8,3},{0x15c33d8,4},{0x156e3cc,5}};
    std::set<std::pair<std::uint64_t,unsigned>> seen;
    std::uint64_t va,allocation,result;
    unsigned seed,kind,n,value;
    std::string a,b,c,d;
    while (in>>va>>seed>>kind>>n>>value>>allocation>>result>>a>>b>>c>>d) {
        if (!kinds.count(va) || kinds.at(va)!=kind || seed>=16 || n>31 || value>255 ||
            !seen.emplace(va,seed).second) return 3;
        auto obj=bytes(a), storage=bytes(b);
        auto got=gt403::ByteVectorLifecycle::apply(kind,obj,storage,0xa00100,allocation,n,static_cast<std::uint8_t>(value));
        if (got!=result || obj!=bytes(c) || storage!=bytes(d)) {
            std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<std::dec<<seed<<"\n";
            return 1;
        }
    }
    if (!in.eof() || seen.size()!=kinds.size()*16) return 4;
    std::cout<<"112 native/compiled byte-vector lifecycle comparisons passed\n";
}
