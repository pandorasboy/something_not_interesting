#include <algorithm>
#include "gt403/recovered_geometry.hpp"
#include <cfenv>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include <set>
#include <utility>
using namespace gt403::RecoveredGeometryModel;
static std::vector<std::string> split(const std::string& s,char sep) {
    std::vector<std::string> out;std::istringstream stream(s);std::string v;
    while(std::getline(stream,v,sep))out.push_back(v);
    return out;
}
static std::vector<std::uint64_t> words(const std::string& s) {
    std::vector<std::uint64_t> out;for(const auto& v:split(s,','))out.push_back(std::stoull(v,nullptr,16));return out;
}
int main(int argc,char** argv) {
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string line;
    if(!std::getline(f,line)||std::fegetround()!=FE_TONEAREST)return 2;
    if(line!="elf_va\toperation\twidth\tseed\tinputs_a\tinputs_b\toutputs\tincoming_fpsr\toutgoing_fpsr")return 2;
    std::set<std::pair<std::string,unsigned>> seen;
    unsigned count=0;
    while(std::getline(f,line)) {
        const auto cols=split(line,'\t');
        if(cols.size()!=9)return 2;
        const auto op=cols[1];const unsigned width=std::stoul(cols[2]),seed=std::stoul(cols[3]);
        if(seed>=32||!seen.emplace(cols[0],seed).second)return 2;
        auto av=words(cols[4]),bv=words(cols[5]),expected=words(cols[6]);Words a{},b{},out{};
        if(av.size()!=16||bv.size()!=16)return 2;
        std::copy(av.begin(),av.end(),a.begin());std::copy(bv.begin(),bv.end(),b.begin());
        if(std::feclearexcept(FE_ALL_EXCEPT))return 2;
        const unsigned incoming=std::stoul(cols[7],nullptr,16);
        if(incoming!=0&&incoming!=16)return 2;
        if(op=="matrix3")out=width==32?matrix3<float>(a,b):matrix3<double>(a,b);
        else if(op=="matrix4")out=width==32?matrix4<float>(a,b):matrix4<double>(a,b);
        else if(op=="dot3")out=dot3(a,b);
        else if(op=="dot4")out=dot4(a,b);
        else if(op=="rectadd")out=rectadd(a,b);
        else if(op=="overlap")out=overlap(a,b);
        else if(op=="bounds")out=bounds(a,b);
        else if(op=="ioverlap")out=ioverlap(a,b);
        else if(op=="ibounds")out=ibounds(a,b);
        else return 2;
        const auto flags=std::fetestexcept(FE_ALL_EXCEPT);
        const unsigned status=incoming|((flags&FE_INEXACT)?16U:0U);
        const unsigned num=(op=="matrix3"||op=="matrix4")?9:op=="dot3"||op=="dot4"?1:4;
        if((flags&~FE_INEXACT)||status!=std::stoul(cols[8],nullptr,16)||expected.size()!=num) {
            std::cerr<<"status mismatch "<<cols[0]<<" seed "<<seed<<" host "<<flags<<" expected "<<cols[8]<<'\n';return 1;
        }
        for(unsigned i=0;i<num;++i)if(out[i]!=expected[i]){
            std::cerr<<"value mismatch "<<cols[0]<<" seed "<<seed<<" slot "<<i<<" actual "<<std::hex<<out[i]<<" expected "<<expected[i]<<'\n';return 1;
        }
        ++count;
    }
    if(count!=480)return 2;
    std::cout<<count<<" direct native/compiled C++ recovered geometry cases passed\n";
}
