#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
using U=std::uint64_t;
using Bytes=std::array<U,768>;
// Bounded empty-range contract: no element is constructed or touched.
static U copy_empty(U first,U last,U result,Bytes& storage){
    if(first!=last)throw std::invalid_argument("nonempty range");
    (void)storage;
    return result;
}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-empty-statcard-copy-v1")return 2;
    std::set<U> seen;
    U va,seed,first,last,result,allocator,actual;
    f>>std::hex;
    while(f>>va){
        if(!(f>>seed>>first>>last>>result>>allocator>>actual))return 3;
        if(va!=0x160419c||seed>=32||!seen.insert(seed).second||allocator!=0xc00100||first!=last)return 3;
        const std::array<U,4> src{0,0x900100,0x900178,0x9001f0};
        const std::array<U,4> dst{0,0xa00100,0xa00178,0xa001f0};
        if(first!=src[(seed/2)%4]||result!=dst[(seed/2)/4])return 3;
        Bytes before{},after{};
        for(auto* a:{&before,&after})for(auto& x:*a)if(!(f>>x)||x>255)return 3;
        if(copy_empty(first,last,result,before)!=actual||before!=after)return 1;
    }
    if(!f.eof()||seen.size()!=32)return 3;
    std::cout<<"1 distinct root, 32 native/compiled comparisons passed\n";
}
