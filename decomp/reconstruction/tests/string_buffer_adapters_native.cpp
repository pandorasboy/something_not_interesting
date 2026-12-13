#include "gt403/string_buffer_adapters.hpp"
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
    const std::map<std::uint64_t,std::pair<unsigned,unsigned>> roots={
        {0x15b5db4,{0,1}},{0x15c0520,{0,4}},{0x15bf9b0,{1,1}},{0x15c0580,{1,4}},
        {0x160803c,{2,1}},{0x16114e8,{2,4}},{0x14064d0,{3,1}},{0x1406658,{3,4}}};
    std::set<std::pair<std::uint64_t,unsigned>> seen;
    std::uint64_t va,src,dest,result;
    unsigned seed,kind,width,n;
    std::uint32_t value;
    std::string a,b;
    while (in>>va>>seed>>kind>>width>>n>>value>>src>>dest>>result>>a>>b) {
        if (!roots.count(va) || roots.at(va)!=std::make_pair(kind,width) ||
            seed>=16 || n>9 || !seen.emplace(va,seed).second) return 3;
        auto initial=bytes(a);
        auto got=gt403::StringBufferAdapters::apply(kind,width,n,value,src,dest,0xa00100,initial);
        if (got!=result || initial!=bytes(b)) {
            std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<std::dec<<seed<<"\n";
            return 1;
        }
    }
    if (!in.eof() || seen.size()!=roots.size()*16) return 4;
    std::cout<<"128 native/compiled character-buffer comparisons passed\n";
}
