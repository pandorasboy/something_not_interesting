#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
using U=std::uint64_t;
using Bytes=std::array<U,256>;
// Equal input iterators mean no destination construction or assignment.
static U copy_empty(U first,U last,U result,Bytes& storage){
    if(first!=last)throw std::invalid_argument("nonempty range");
    (void)storage;return result;
}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-empty-copy-wrappers-v1")return 2;
    const std::map<U,U> strides{{0x122ba5c,8},{0xab590c,8},{0x122bb50,8},{0xa70f30,8},{0x122bd6c,32},{0x122c29c,32},{0x122b9b4,8},{0x122c060,8},{0x122c1d4,8},{0x122c4d8,8},{0x122c254,8},{0x122c5b8,8}};
    std::set<std::pair<U,U>> seen;
    U v,seed,first,last,result,actual;f>>std::hex;
    while(f>>v){
        if(!(f>>seed>>first>>last>>result>>actual)||!strides.count(v)||seed>=32||!seen.emplace(v,seed).second||first!=last)return 3;
        const U stride=strides.at(v);
        const std::array<U,4> src{0,0x900100,0x900100+stride,0x900100+2*stride};
        const std::array<U,4> dst{0,0xa00100,0xa00100+stride,0xa00100+2*stride};
        if(first!=src[(seed/2)%4]||result!=dst[(seed/2)/4])return 3;
        Bytes before{},after{};for(auto* p:{&before,&after})for(auto& x:*p)if(!(f>>x)||x>255)return 3;
        if(copy_empty(first,last,result,before)!=actual||before!=after)return 1;
    }
    if(!f.eof()||strides.size()!=12||seen.size()!=384)return 3;
    std::cout<<"12 distinct roots, 384 native/compiled comparisons passed\n";
}
