#include "gt403/short_geometry.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::ShortGeometryModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-short-geometry-retry-v1")return 2;
    const std::map<U,U> roots={{0x9f346c,0},{0x9f34b8,1},{0x9f4570,2},{0x9f45cc,3},
      {0xa635dc,4},{0xa6361c,5},{0xb68f78,6},{0x1099388,7},{0x16b895c,8},{0x17601d8,9},{0x9e3ab8,10}};
    std::map<U,std::set<U>> seen;U va,seed,k,na,nr;unsigned total=0;f>>std::hex;
    while(f>>va>>seed>>k>>na>>nr){
        const auto it=roots.find(va);if(it==roots.end()||k!=it->second||seed>=32||na>64||nr>36||!seen[va].insert(seed).second)return 3;
        Values v(na),want(nr);for(auto& x:v)if(!(f>>x))return 3;for(auto& x:want)if(!(f>>x))return 3;
        if(Evaluate(k,v)!=want){std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<seed<<"\n";return 1;}++total;
    }
    if(!f.eof()||seen.empty())return 3;
    for(const auto& p:seen)if(p.second.size()!=32)return 3;
    std::cout<<seen.size()<<" independent short-geometry-retry models, "<<total<<" native/compiled comparisons\n";
}
