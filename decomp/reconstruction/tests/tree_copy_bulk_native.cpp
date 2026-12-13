#include "gt403/tree_copy_bulk.hpp"
#include <fstream>
#include <iostream>
#include <string>
using namespace gt403::TreeCopyBulkModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-tree-copy-bulk-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,receiver,parent,root,allocate,copy,expected;
    unsigned seed,size,n;
    auto read=[&](Bytes& b){for(auto& x:b){unsigned v;if(!(f>>v)||v>255)return false;x=static_cast<std::uint8_t>(v);}return true;};
    while(f>>va){
        if(!(f>>seed>>size>>n>>receiver>>parent>>root>>allocate>>copy)||seed>=16||!size||size>1024||!n||n>7||!seen[va].insert(seed).second)return 3;
        std::map<U,Bytes> source;std::vector<Node> dest;
        for(unsigned i=0;i<n;++i){U p;Bytes b(size+64);if(!(f>>p)||!read(b)||!source.emplace(p,std::move(b)).second)return 4;}
        for(unsigned i=0;i<n;++i){U p;Bytes b(size+64);if(!(f>>p)||!read(b))return 5;dest.push_back({p,std::move(b)});}
        if(!(f>>expected))return 6;
        std::vector<Bytes> want(n,Bytes(size+64));
        for(auto& b:want)if(!read(b))return 7;
        unsigned count;if(!(f>>count)||count!=n*(copy?2u:1u))return 8;
        std::vector<Event> events(count);
        for(auto& e:events)for(auto& x:e)if(!(f>>x))return 9;
        auto got=Copy(source,dest,receiver,allocate,copy,size).run(root,parent);
        if(got.root!=expected||got.events!=events)return 10;
        for(unsigned i=0;i<n;++i)if(dest[i].bytes!=want[i]){std::cerr<<"mismatch "<<va<<" "<<seed<<" node "<<i<<"\n";return 11;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 12;
    for(const auto& item:seen)if(item.second.size()!=16)return 13;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*16<<"\n";
}
