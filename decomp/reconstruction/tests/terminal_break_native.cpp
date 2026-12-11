#include "gt403/terminal_break.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::TerminalBreakModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-terminal-break-v1")return 2;
    const std::set<U> roots={0x9dd420,0x9e66bc,0xa1844c,0xaa6168,0xaa919c,0xaaa3d4,0xabbb2c,0xabeff4,0xac19e8,0xad113c,0xb2bfd4,0xd96a7c,0xdbc930,0xf179f0,0x10a8218,0x113a340,0x121be2c,0x121bf30,0x1766ed0};
    std::map<U,std::set<U>> seen;U va,seed,word,kind,imm;unsigned total=0;f>>std::hex;
    while(f>>va>>seed>>word>>kind>>imm){
        if(!roots.count(va)||seed>=16||!seen[va].insert(seed).second||word!=0xd4200020u)return 3;
        State in{},want{};for(auto& x:in)if(!(f>>x))return 3;for(auto& x:want)if(!(f>>x))return 3;
        const auto got=Execute(in,static_cast<std::uint32_t>(word));
        if(got.state!=want||static_cast<U>(got.outcome)!=kind||got.immediate!=imm)return 1;
        ++total;
    }
    if(!f.eof()||seen.size()!=roots.size())return 3;
    for(const auto& p:seen)if(p.second.size()!=16)return 3;
    // Reject ordinary RET and non-BRK exception instructions.
    for(auto w:{0xd65f03c0u,0xd4000001u,0xd4400000u}){
        try{(void)Execute({},w);return 1;}catch(const std::invalid_argument&){}
    }
    std::cout<<seen.size()<<" terminal BRK contracts, "<<total<<" full-state native/compiled comparisons\n";
}
