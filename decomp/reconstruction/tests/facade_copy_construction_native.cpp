#include "gt403/facade_copy_construction.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::FacadeCopyConstructionModel;
bool read(std::istream& f,gt403::FacadeCopyConstructionModel::State& s){auto& a=s.base;for(auto p:{&a.alloc.globals,&a.alloc.counter,&a.alloc.node,&a.alloc.payload,&a.alloc.handle,&a.empty,&a.facade,&a.manager,&a.profile,&a.instances,&a.session,&a.population,&a.singleton,&s.source})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const gt403::FacadeCopyConstructionModel::State& aa,const gt403::FacadeCopyConstructionModel::State& bb){auto& a=aa.base;auto& b=bb.base;auto& x=a.alloc;auto& y=b.alloc;return x.globals==y.globals&&x.counter==y.counter&&x.node==y.node&&x.payload==y.payload&&x.handle==y.handle&&a.empty==b.empty&&a.facade==b.facade&&a.manager==b.manager&&a.profile==b.profile&&a.instances==b.instances&&a.session==b.session&&a.population==b.population&&a.singleton==b.singleton&&aa.source==bb.source;}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-facade-copy-construction-v1")return 2;
    std::map<U,std::set<U>> seen;U va,seed,kind,bias,heap,reentrant,point;f>>std::hex;std::size_t comparisons=0;
    while(f>>va>>seed>>kind>>bias>>heap>>reentrant>>point){
        if(seed>=16||kind!=2||reentrant>1||!seen[va].insert(seed).second)return 3;
        gt403::FacadeCopyConstructionModel::State s,w;U result,n;
        if(!read(f,s)||!(f>>result)||!read(f,w)||!(f>>n)||n!=4)return 4;
        std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 4;
        const auto got=Construct(s,bias,heap,reentrant,point);
        if(got.value!=result||got.events!=events||!equal(s,w)){std::cerr<<"facade mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=1||comparisons!=16)return 5;
    for(const auto& item:seen)if(item.second.size()!=16)return 5;
    std::cout<<"models=1 comparisons=16\n";
}
