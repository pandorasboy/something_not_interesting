#include "gt403/display_coordinates.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
using namespace gt403::DisplayCoordinateModel;
static std::vector<std::string> split(const std::string& s,char sep){
    std::vector<std::string> out;std::istringstream stream(s);std::string v;
    while(std::getline(stream,v,sep))out.push_back(v);
    return out;
}
static std::uint32_t number(const std::string& s){return static_cast<std::uint32_t>(std::stoul(s,nullptr,16));}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||line!="elf_va\toperation\tseed\tinputs\toutputs\tfpsr\tused_objects"||std::fegetround()!=FE_TONEAREST)return 2;
    std::set<std::pair<std::string,unsigned>> seen;
    unsigned count=0;
    while(std::getline(f,line)){
        auto c=split(line,'\t');if(c.size()!=7)return 2;
        auto seed=std::stoul(c[2]);if(seed>=64||!seen.emplace(c[0],seed).second)return 2;
        auto vals=split(c[3],',');if(vals.size()!=16)return 2;
        Words p{};for(unsigned i=0;i<16;++i)p[i]=number(vals[i]);
        if(std::feclearexcept(FE_ALL_EXCEPT))return 2;
        auto result=evaluate(c[1],p);
        Result expected;for(auto& v:split(c[4],','))expected.push_back(number(v));
        auto flags=std::fetestexcept(FE_ALL_EXCEPT);
        if((flags&~FE_INEXACT)||((flags&FE_INEXACT)?16U:0U)!=number(c[5])||result!=expected){
            std::cerr<<"semantic mismatch "<<c[0]<<" "<<c[1]<<" seed "<<seed<<" flags "<<flags<<" expected fpsr "<<c[5]<<"\n";
            for(auto v:result){std::cerr<<std::hex<<v<<" ";}std::cerr<<"\n";
            for(auto v:expected){std::cerr<<std::hex<<v<<" ";}std::cerr<<"\n";
            return 1;
        }
        ++count;
    }
    if(count!=1536)return 2;
    std::cout<<count<<" direct native/compiled C++ display coordinate cases passed\n";
}
