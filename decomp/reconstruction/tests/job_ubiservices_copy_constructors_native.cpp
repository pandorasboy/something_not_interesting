#include "gt403/job_ubiservices_copy_constructors.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::JobUbiservicesCopyConstructorsModel;
using gt403::AllocatorFamiliesModel::Event;
using gt403::AsyncPrivateConstructionModel::Copy;
using gt403::AsyncPrivateConstructionModel::Length;
bool read(std::istream& f,State& s){auto& a=s.wait.base;for(auto p:{&a.globals,&a.counter,&a.node,&a.payload,&a.handle,&a.source,&a.empty,&a.terminal,&a.selector,&s.wait.source,&s.wait.step,&s.wait.first,&s.wait.second,&s.facade,&s.manager,&s.profile,&s.instances,&s.session,&s.population,&s.singleton,&s.copySource})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const State& a,const State& b){auto& x=a.wait.base;auto& y=b.wait.base;return x.globals==y.globals&&x.counter==y.counter&&x.node==y.node&&x.payload==y.payload&&x.handle==y.handle&&x.source==y.source&&x.empty==y.empty&&x.terminal==y.terminal&&x.selector==y.selector&&a.wait.source==b.wait.source&&a.wait.step==b.wait.step&&a.wait.first==b.wait.first&&a.wait.second==b.wait.second&&a.facade==b.facade&&a.manager==b.manager&&a.profile==b.profile&&a.instances==b.instances&&a.session==b.session&&a.population==b.population&&a.singleton==b.singleton&&a.copySource==b.copySource;}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-job-ubiservices-copy-constructors-v1")return 2;
    std::map<U,std::set<U>> seen;U va,seed,bias,heap,reentrant,selector,point,priv,base,attr,opaque,wait,member,def,timeout,finalPoint,http,storage,response;f>>std::hex;std::size_t comparisons=0;
    while(f>>va>>seed>>bias>>heap>>reentrant>>selector>>point>>priv>>base>>attr>>opaque>>wait>>member>>def>>timeout>>finalPoint>>http>>storage>>response){
        if(seed>=16||reentrant>1||selector>1||!seen[va].insert(seed).second)return 3;
        State s,w;U n;
        if(!read(f,s)||!read(f,w)||!(f>>n)||n!=44)return 4;
        std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n!=2)return 4;
        std::vector<Copy> copies(n);for(auto& e:copies)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n!=2)return 4;
        std::vector<Length> lengths(n);for(auto& e:lengths)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n!=6)return 4;
        std::vector<Event> pthread(n);for(auto& e:pthread)for(auto& x:e)if(!(f>>x))return 4;
        const auto got=Construct(s,bias,heap,reentrant,selector,point,priv,base,attr,opaque,wait,member,def,timeout,finalPoint,http,storage,response);
        if(got.events!=events||got.copies!=copies||got.lengths!=lengths||got.pthread!=pthread||!equal(s,w)){
            std::cerr<<"JobUbiservicesCall mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;
        }
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=7||comparisons!=112)return 5;
    for(const auto& item:seen)if(item.second.size()!=16)return 5;
    std::cout<<"models=7 comparisons=112\n";
}
