#include "gt403/vector_copy_bulk.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::VectorCopyBulkModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-vector-copy-bulk-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,begin,addr,alloc,copy;unsigned seed,kind,stride,n,capacity,count;
    auto read=[&](Bytes& b){for(auto& x:b){unsigned v;if(!(f>>v)||v>255)return false;x=std::uint8_t(v);}return true;};
    while(f>>va){
        if(!(f>>seed>>kind>>stride>>n>>capacity>>begin>>addr>>alloc>>copy)||seed>=16||kind>3||!stride||stride>1024||n>7||capacity<n||capacity>9||!seen[va].insert(seed).second)return 3;
        Bytes obj(64),source(64),payload(std::max(1u,capacity*stride)),dst(std::max(1u,n*stride)+32),want(64),wd(dst.size());
        if(!read(obj)||!read(source)||!read(payload)||!read(dst)||!read(want)||!read(wd)||!(f>>count)||count>2)return 4;
        if(get(source,0)!=begin||get(source,8)!=begin+n*stride||get(source,16)!=begin+capacity*stride)return 4;
        std::vector<Event> events(count);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 5;
        if(Execute(kind,stride,n,obj,source,payload,dst,addr,alloc,copy)!=events||obj!=want||dst!=wd){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 6;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 7;
    for(const auto& item:seen)if(item.second.size()!=16)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*16<<"\n";
}
