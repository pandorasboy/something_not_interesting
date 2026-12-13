#include "gt403/vector_range_erase.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::VectorRangeEraseModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-vector-range-erase-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,stride,first,end,target;unsigned seed,kind;
    auto read=[&](Buffer& b){for(auto& x:b){unsigned v;if(!(f>>v)||v>255)return false;x=static_cast<std::uint8_t>(v);}return true;};
    while(f>>va){
        if(!(f>>seed>>kind>>stride>>first>>end>>target)||seed>=16||kind>1||!seen[va].insert(seed).second)return 3;
        Buffer b{},want{};unsigned count;
        if(!read(b)||!read(want)||!(f>>count)||count>6)return 4;
        std::vector<Event> events(count);
        for(auto& e:events)for(auto& x:e)if(!(f>>x))return 5;
        if(Execute(b,kind,stride,first,end,target)!=events||b!=want){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 6;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 7;
    for(auto& [v,seeds]:seen)if(seeds.size()!=16)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*16<<"\n";
}
