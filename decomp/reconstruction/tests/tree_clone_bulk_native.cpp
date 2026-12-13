#include "gt403/tree_clone_bulk.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::TreeCloneBulkModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-tree-clone-bulk-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,node,allocate,copy,result;unsigned seed,kind,size,color;
    auto read=[&](Bytes& b){for(auto& x:b){unsigned v;if(!(f>>v)||v>255)return false;x=static_cast<std::uint8_t>(v);}return true;};
    while(f>>va){
        if(!(f>>seed>>kind>>size>>node >>allocate>>copy>>color)||seed>=16||kind!=0||color>1||!size||size>1024||!seen[va].insert(seed).second)return 3;
        Bytes b(size+64),source(size),want(size+64);unsigned count;
        if(!read(b)||!read(source)||!(f>>result)||!read(want)||!(f>>count)||count>2)return 4;
        std::vector<Event> events(count);
        for(auto& e:events)for(auto& x:e)if(!(f>>x))return 5;
        auto got=Clone(b,source,color,node,allocate,copy);
        if(got.events!=events||got.value!=result||b!=want){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 6;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 7;
    for(const auto& item:seen)if(item.second.size()!=16)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*16<<"\n";
}
