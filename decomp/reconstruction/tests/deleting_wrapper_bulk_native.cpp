#include "gt403/deleting_wrapper_bulk.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::DeletingWrapperBulkModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-deleting-wrapper-bulk-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,receiver,destructor,freeEndpoint;unsigned seed;
    while(f>>va){
        if(!(f>>seed>>receiver>>destructor>>freeEndpoint)||seed>=16||!seen[va].insert(seed).second)return 3;
        std::array<Event,2> want{};
        for(auto& e:want)for(auto& x:e)if(!(f>>x))return 4;
        if(DestroyThenDelete(receiver,destructor,freeEndpoint)!=want){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 6;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 7;
    for(const auto& item:seen)if(item.second.size()!=16)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*16<<"\n";
}
