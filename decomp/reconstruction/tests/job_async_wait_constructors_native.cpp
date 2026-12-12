#include "gt403/job_async_wait_constructors.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::JobAsyncWaitConstructorsModel;
using gt403::AllocatorFamiliesModel::Event;
using gt403::AsyncPrivateConstructionModel::Copy;
using gt403::AsyncPrivateConstructionModel::Length;
bool read(std::istream& f,State& s){auto& a=s.base;for(auto p:{&a.globals,&a.counter,&a.node,&a.payload,&a.handle,&a.source,&a.empty,&a.terminal,&a.selector,&s.source,&s.step,&s.first,&s.second})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const State& a,const State& b){auto& x=a.base;auto& y=b.base;return x.globals==y.globals&&x.counter==y.counter&&x.node==y.node&&x.payload==y.payload&&x.handle==y.handle&&x.source==y.source&&x.empty==y.empty&&x.terminal==y.terminal&&x.selector==y.selector&&a.source==b.source&&a.step==b.step&&a.first==b.first&&a.second==b.second;}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-job-async-wait-constructors-v1")return 2;
    std::map<U,std::set<U>> seen;U va,seed,bias,heap,reentrant,selector,point,priv,base,attr,opaque,wait,member,def,timeout;f>>std::hex;std::size_t comparisons=0;
    while(f>>va>>seed>>bias>>heap>>reentrant>>selector>>point>>priv>>base>>attr>>opaque>>wait>>member>>def>>timeout){
        if(seed>=16||reentrant>1||selector>1||!seen[va].insert(seed).second)return 3;
        State s,w;U n;
        if(!read(f,s)||!read(f,w)||!(f>>n)||n!=16)return 4;
        std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n!=1)return 4;
        std::vector<Copy> copies(n);for(auto& e:copies)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n!=1)return 4;
        std::vector<Length> lengths(n);for(auto& e:lengths)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n!=3)return 4;
        std::vector<Event> pthread(n);for(auto& e:pthread)for(auto& x:e)if(!(f>>x))return 4;
        const auto got=Construct(s,bias,heap,reentrant,selector,point,priv,base,attr,opaque,wait,member,def,timeout);
        if(got.events!=events||got.copies!=copies||got.lengths!=lengths||got.pthread!=pthread||!equal(s,w)){
            std::cerr<<"JobAsyncWait mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;
        }
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=67||comparisons!=1072)return 5;
    for(const auto& item:seen)if(item.second.size()!=16)return 5;
    std::cout<<"models=67 comparisons=1072\n";
}
