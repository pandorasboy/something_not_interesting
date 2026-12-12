#include "gt403/http_default_construction.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::HttpDefaultConstructionModel;
bool read(std::istream& f,State& s){for(auto p:{&s.alloc.globals,&s.alloc.counter,&s.alloc.node,&s.alloc.payload,&s.alloc.handle,&s.empty})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const State& a,const State& b){auto& x=a.alloc;auto& y=b.alloc;return x.globals==y.globals&&x.counter==y.counter&&x.node==y.node&&x.payload==y.payload&&x.handle==y.handle&&a.empty==b.empty;}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-http-default-construction-v1")return 2;
    std::map<U,std::set<U>> seen;U va,seed,kind,bias,heap,reentrant,ip,rp,tp;f>>std::hex;std::size_t comparisons=0;
    while(f>>va>>seed>>kind>>bias>>heap>>reentrant>>ip>>rp>>tp){
        if(seed>=16||kind>5||reentrant>1||!seen[va].insert(seed).second)return 3;
        State s,w;U result,n;
        if(!read(f,s)||!(f>>result)||!read(f,w)||!(f>>n)||n!=(kind>=2?4u:0u))return 4;
        std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 4;
        const auto got=Construct(s,kind,bias,heap,reentrant,ip,rp,tp);
        if(got.value!=result||got.events!=events||!equal(s,w)){std::cerr<<"HTTP default mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=6||comparisons!=96)return 5;
    for(const auto& item:seen)if(item.second.size()!=16)return 5;
    std::cout<<"models=6 comparisons=96\n";
}
