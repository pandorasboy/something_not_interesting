#include "gt403/destructor_dispatch.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::DestructorDispatch;
int main(int argc,char** argv){
    if(argc!=4)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-destructor-dispatch-v1")return 2;
    f>>std::hex;std::map<U,std::set<U>> seen;U va,seed,kind,receiver,pointee,first,second,count;
    const auto expected_kind=std::stoull(argv[3]);
    while(f>>va){
        if(!(f>>seed>>kind>>receiver>>pointee>>first>>second>>count)||seed>=16||kind!=expected_kind||count>2||!seen[va].insert(seed).second)return 3;
        std::vector<Event> expected(count);for(auto& e:expected)for(auto& x:e)if(!(f>>x))return 4;
        if(Apply(static_cast<unsigned>(kind),receiver,pointee,first,second)!=expected){
            std::cerr<<std::hex<<"mismatch "<<va<<" "<<seed<<"\n";return 5;
        }
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 6;
    for(const auto& kv:seen)if(kv.second.size()!=16)return 7;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*16<<"\n";
}
