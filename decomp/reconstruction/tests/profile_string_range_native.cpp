#include "gt403/profile_string_range.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <utility>
#include <vector>

static std::vector<std::uint8_t> bytes(const std::string& s) {
    if (s=="-") return {};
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
    std::uint64_t va,src,dest,result;
    unsigned seed,kind,n;
    std::string a,b,c,d,e,g;
    while (in>>va>>seed>>kind>>n>>src>>dest>>result>>a>>b>>c>>d>>e>>g) {
        if (!((va==0x16305b4 && kind==0)||(va==0x165b244 && kind==1)) || seed>=16 || n>7 ||
            !seen.emplace(va,seed).second) return 3;
        auto obj=bytes(a), storage=bytes(c);
        auto got=gt403::ProfileStringRange::apply(kind,obj,bytes(b),0x900100,src,n,storage,0xa00100,dest,bytes(d));
        if (got!=result || obj!=bytes(e) || storage!=bytes(g)) {
            std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<std::dec<<seed<<"\n";
            return 1;
        }
    }
    if (!in.eof() || seen.size()!=32) return 4;
    std::cout<<"32 native/compiled conditional String range comparisons passed\n";
}
