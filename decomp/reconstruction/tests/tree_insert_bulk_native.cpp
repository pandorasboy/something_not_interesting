#include "gt403/tree_insert_bulk.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::TreeInsertBulkModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-tree-insert-bulk-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,node,x,p,alloc,copy,want_node;unsigned seed,size,width,sign,n;
    auto read=[&](Bytes& b){for(auto& x:b){unsigned v;if(!(f>>v)||v>255)return false;x=static_cast<std::uint8_t>(v);}return true;};
    while(f>>va){
        Tree t{};
        if(!(f>>seed>>size>>width>>sign>>t.obj>>node>>x>>p>>n>>alloc>>copy)||seed>=16||!size||size>1024||(width!=4&&width!=8)||width>size||sign>1||n>3||!seen[va].insert(seed).second)return 3;
        for(auto& a:t.addresses)if(!(f>>a))return 4;
        Bytes src(size);if(!read(src))return 4;
        for(unsigned i=0;i<5;++i){t.blobs[i].resize(i?64+size:64);if(!read(t.blobs[i]))return 4;}
        if(!(f>>want_node)||want_node!=node)return 5;
        auto want=t.blobs;for(auto& b:want)if(!read(b))return 5;
        unsigned count;if(!(f>>count)||count>2)return 5;
        std::vector<Event> ev(count);for(auto& e:ev)for(auto& a:e)if(!(f>>a))return 5;
        if(t.Insert(node,x,p,src,width,sign,alloc,copy)!=ev||t.blobs!=want){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 6;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 7;
    for(const auto& item:seen)if(item.second.size()!=16)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*16<<"\n";
}
