#include "gt403/job_destructor_forwarding.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::JobDestructorForwardingModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-job-destructor-forwarding-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va;unsigned seed,kind,index,off,derivedAuto,n;
    auto read=[&](Bytes& b){for(auto& x:b){unsigned v;if(!(f>>v)||v>255)return false;x=std::uint8_t(v);}return true;};
    while(f>>va){
        Model m{};Bytes want{};
        if(!(f>>seed>>kind>>index>>off>>derivedAuto>>m.dp>>m.jp>>m.hp>>m.member>>m.base)||seed>=16||kind>4||index>1||derivedAuto>1||!seen[va].insert(seed).second)return 3;
        for(auto& x:m.a)if(!(f>>x))return 4;
        for(auto& x:m.f)if(!(f>>x))return 4;
        for(auto& x:m.h)if(!(f>>x))return 4;
        if(!read(m.obj)||!read(want)||!(f>>n)||n>16)return 5;
        std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 5;
        m.execute(kind,index,off,derivedAuto);if(m.obj!=want||m.ev!=events){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 6;}
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 7;
    for(const auto& item:seen)if(item.second.size()!=16)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*16<<"\n";
}
