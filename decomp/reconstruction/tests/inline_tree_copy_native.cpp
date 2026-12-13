#include "gt403/inline_tree_copy.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>

using namespace gt403::InlineTreeCopyModel;
int main(int argc,char** argv) {
    if (argc!=2) return 1;
    std::ifstream f(argv[1]);std::string magic;
    if (!(f>>magic) || magic!="gt403-inline-tree-copy-v1") return 2;
    const std::map<U,std::pair<unsigned,unsigned>> roots={
        {0x9e83b0,{56,24}},{0x9ead08,{56,24}},{0x9ed4bc,{56,24}},
        {0xa16d54,{56,24}},{0xaa0060,{56,24}},{0xac2290,{56,24}},
        {0xac3450,{56,24}},{0xb7b12c,{56,24}},{0xf0e91c,{56,24}},
        {0xb6825c,{40,8}},{0xb68378,{40,8}},{0xdbbe88,{40,8}},
        {0xdbbd64,{40,2}},{0xeb2a80,{48,16}}};
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,parent,root,expected;
    unsigned seed,size,width,n;
    auto read=[&](Bytes& b){for(auto& x:b){unsigned v;if(!(f>>v)||v>255)return false;x=static_cast<std::uint8_t>(v);}return true;};
    while(f>>va) {
        if (!(f>>seed>>size>>width>>n>>parent>>root) || !roots.count(va) ||
            roots.at(va)!=std::make_pair(size,width) || seed>=16 || !n || n>7 ||
            !seen[va].insert(seed).second) return 3;
        std::map<U,Bytes> source;std::vector<Node> dest;
        for(unsigned i=0;i<n;++i){U p;Bytes b(size+32);if(!(f>>p)||!read(b)||!source.emplace(p,std::move(b)).second)return 4;}
        for(unsigned i=0;i<n;++i){U p;Bytes b(size+32);if(!(f>>p)||!read(b))return 5;dest.push_back({p,std::move(b)});}
        if(!(f>>expected))return 6;
        std::vector<Bytes> want(n,Bytes(size+32));
        for(auto& b:want)if(!read(b))return 7;
        unsigned count;if(!(f>>count)||count!=n)return 8;
        std::vector<Allocation> events(count);
        for(auto& e:events)for(auto& x:e)if(!(f>>x))return 9;
        auto got=Copy(source,dest,size,width).run(root,parent);
        if(got.root!=expected||got.allocations!=events)return 10;
        for(unsigned i=0;i<n;++i)if(dest[i].bytes!=want[i]){std::cerr<<"mismatch "<<va<<" "<<seed<<" node "<<i<<"\n";return 11;}
    }
    if(!f.eof()||seen.size()!=roots.size())return 12;
    for(const auto& item:seen)if(item.second.size()!=16)return 13;
    std::cout<<"224 native/compiled inline tree-copy comparisons passed\n";
}
