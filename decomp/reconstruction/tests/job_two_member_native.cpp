#include "gt403/job_destructor_forwarding.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::JobDestructorForwardingModel;
int main(int argc,char** argv){
    if(argc!=2)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-job-two-member-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va;unsigned seed,off1,off2,n;U member1,member2;
    auto read=[&](Bytes& b){for(auto& x:b){unsigned v;if(!(f>>v)||v>255)return false;x=std::uint8_t(v);}return true;};
    while(f>>va){
        Model m{};Bytes want{};
        if(!(f>>seed>>off1>>off2>>m.dp>>m.jp>>m.hp>>member1>>member2>>m.base)||seed>=32||off1<=off2||off2<0xe0||off1>504||off1%8||off2%8||!seen[va].insert(seed).second)return 3;
        for(auto& x:m.a)if(!(f>>x))return 4;
        for(auto& x:m.f)if(!(f>>x))return 4;
        for(auto& x:m.h)if(!(f>>x))return 4;
        if(!read(m.obj)||!read(want)||!(f>>n)||n>16)return 5;
        std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 5;
        m.put(0,m.dp);m.call(member1,off1);m.call(member2,off2);m.job();
        if(m.obj!=want||m.ev!=events){std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 6;}
    }
    if(!f.eof()||seen.size()!=14)return 7;
    for(const auto& item:seen)if(item.second.size()!=32)return 8;
    std::cout<<"14 distinct roots, 448 native/compiled comparisons passed\n";
}
