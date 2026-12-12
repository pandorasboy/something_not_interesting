#include "gt403/critical_section_constructors.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using M=gt403::CriticalSectionConstructorsModel;
int main(int argc,char**argv){
    if(argc!=2)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-critical-section-constructors-v1")return 2;
    f>>std::hex;std::map<std::uint64_t,std::set<unsigned>> seen;
    auto read=[&](auto& a){for(auto& b:a){unsigned v;if(!(f>>v)||v>255)throw std::runtime_error("byte");b=static_cast<M::Byte>(v);}};
    std::uint64_t va=0;std::size_t comparisons=0;
    while(f>>va){
        unsigned seed,kind;std::uint64_t base,attr,desc,def;std::uint32_t line,opaque;
        if(!(f>>seed>>kind>>base>>attr>>desc>>line>>def>>opaque)||seed>=16||!seen[va].insert(seed).second)return 3;
        M::Object o,w;read(o);read(w);
        M::Events expected;for(auto& v:expected)if(!(f>>v))return 4;
        const auto actual=M::Construct(o,kind,base,attr,desc,line,def,opaque);
        if(o!=w||actual!=expected){std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<seed<<"\n";return 5;}
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=2||comparisons!=32)return 6;
    for(const auto& item:seen)if(item.second.size()!=16)return 7;
    std::cout<<"models="<<seen.size()<<" comparisons="<<comparisons<<"\n";
}
