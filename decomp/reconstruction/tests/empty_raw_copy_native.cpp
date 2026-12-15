#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <map>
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
    if(!std::getline(f,magic)||magic!="gt403-empty-raw-copy-v1")return 2;
    const std::map<U,U> strides{{0x164a2e4,56},{0x164ab10,56},{0x164ace0,56},{0x164b030,56},{0x164b690,56},{0x164bf78,56},{0x164c538,56},{0x164cf58,56},{0x165007c,56},{0x1656c04,56},{0x1660498,56},{0x15ac994,48},{0x16322cc,48},{0x1633930,48},{0x163ae6c,48},{0x1654258,48},{0x165c22c,48},{0x165c3fc,48},{0x1561a48,8},{0x1608340,8},{0x160e89c,8},{0x1610e94,8},{0x16113dc,8},{0x1611e60,8},{0x15a5cfc,16},{0x1612054,16},{0x162f064,16},{0x162f1d0,16},{0x1631ec0,16},{0x16167d8,32},{0x1616f48,32},{0x16176b8,32},{0x162a6c4,32},{0x162f33c,32},{0x1616328,64},{0x164a5d0,64},{0x164a8bc,64},{0x164cb7c,64},{0x160f670,1},{0x1612208,1},{0x1653160,1},{0x160e71c,4},{0x16204a0,4},{0x1624688,4}};
    std::set<std::pair<U,U>> seen;
    U va,seed,first,last,result,allocator,actual;
    f>>std::hex;
    while(f>>va){
        if(!(f>>seed>>first>>last>>result>>allocator>>actual))return 3;
        if(!strides.count(va)||seed>=32||!seen.emplace(va,seed).second||allocator!=0xc00100||first!=last)return 3;
        const U stride=strides.at(va);
        const std::array<U,4> src{0,0x900100,0x900100+stride,0x900100+2*stride};
        const std::array<U,4> dst{0,0xa00100,0xa00100+stride,0xa00100+2*stride};
        if(first!=src[(seed/2)%4]||result!=dst[(seed/2)/4])return 3;
        Bytes before{},after{};
        for(auto* a:{&before,&after})for(auto& x:*a)if(!(f>>x)||x>255)return 3;
        if(copy_empty(first,last,result,before)!=actual||before!=after)return 1;
    }
    if(!f.eof()||strides.size()!=44||seen.size()!=44*32)return 3;
    std::cout<<"44 distinct roots, 1408 native/compiled comparisons passed\n";
}
