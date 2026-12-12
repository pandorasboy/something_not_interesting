#include "gt403/http_async_construction.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::HttpAsyncConstructionModel;
using gt403::AllocatorFamiliesModel::Event;
using gt403::AsyncPrivateConstructionModel::Copy;
using gt403::AsyncPrivateConstructionModel::Length;
bool read(std::istream& f,State& s){s.payload.resize(1024);for(auto p:{&s.globals,&s.counter,&s.node,&s.payload,&s.handle,&s.source,&s.empty,&s.terminal,&s.selector})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const State& a,const State& b){return a.globals==b.globals&&a.counter==b.counter&&a.node==b.node&&a.payload==b.payload&&a.handle==b.handle&&a.source==b.source&&a.empty==b.empty&&a.terminal==b.terminal&&a.selector==b.selector;}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-http-async-construction-v1")return 2;
    std::map<U,std::set<U>> seen;U va,seed,role,bias,desc,heap,reentrant,selector,point,priv,base,attr,opaque,storage,response,finalPoint;f>>std::hex;std::size_t comparisons=0;
    while(f>>va>>seed>>role>>bias>>desc>>heap>>reentrant>>selector>>point>>priv>>base>>attr>>opaque>>storage>>response>>finalPoint){
        if(seed>=16||role>2||reentrant>1||selector>1||!seen[va].insert(seed).second)return 3;
        State s,w;U n;
        if(!read(f,s)||!read(f,w)||!(f>>n)||n!=24)return 4;
        std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n!=1)return 4;
        std::vector<Copy> copies(n);for(auto& e:copies)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n!=1)return 4;
        std::vector<Length> lengths(n);for(auto& e:lengths)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n!=3)return 4;
        std::vector<Event> pthread(n);for(auto& e:pthread)for(auto& x:e)if(!(f>>x))return 4;
        const auto got=Construct(s,role,bias,desc,heap,reentrant,selector,point,priv,base,attr,opaque,storage,response,finalPoint);
        if(got.events!=events||got.copies!=copies||got.lengths!=lengths||got.pthread!=pthread||!equal(s,w)){
            std::cerr<<"HTTP AsyncResult mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;
        }
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=3||comparisons!=48)return 5;
    for(const auto& item:seen)if(item.second.size()!=16)return 5;
    std::cout<<"models=3 comparisons=48\n";
}
