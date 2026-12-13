#include "gt403/tree_clear_bulk.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::TreeClearBulkModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-tree-clear-bulk-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,root,destroy,deallocate;unsigned seed,kind,n;
    while(f>>va){
        if(!(f>>seed>>kind>>root>>destroy>>deallocate>>n)||seed>=16||kind!=2||n>7||!seen[va].insert(seed).second)return 3;
        Links nodes;
        for(unsigned i=0;i<n;++i){U v,l,r;if(!(f>>v>>l>>r)||!v||!nodes.emplace(v,std::array<U,2>{l,r}).second)return 4;}
        Header b{},want{};
        for(auto* a:{&b,&want})for(auto& x:*a){unsigned v;if(!(f>>v)||v>255)return 4;x=static_cast<std::uint8_t>(v);}
        unsigned count;if(!(f>>count)||count>14)return 4;
        std::vector<Event> events(count);
        for(auto& e:events)for(auto& x:e)if(!(f>>x))return 5;
        if(Clear(b,nodes,root,destroy,deallocate)!=events||b!=want){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 6;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 7;
    for(const auto& item:seen)if(item.second.size()!=16)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*16<<"\n";
}
