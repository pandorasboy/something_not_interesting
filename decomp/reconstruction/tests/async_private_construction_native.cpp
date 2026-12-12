#include "gt403/async_private_construction.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::AsyncPrivateConstructionModel;
bool read(std::istream& f,gt403::AsyncPrivateConstructionModel::State& s){for(auto p:{&s.globals,&s.counter,&s.node,&s.payload,&s.handle,&s.source,&s.empty,&s.terminal,&s.selector})for(auto& x:*p)if(!(f>>x)||x>255)return false;return true;}
bool equal(const gt403::AsyncPrivateConstructionModel::State& a,const gt403::AsyncPrivateConstructionModel::State& b){return a.globals==b.globals&&a.counter==b.counter&&a.node==b.node&&a.payload==b.payload&&a.handle==b.handle&&a.source==b.source&&a.empty==b.empty&&a.terminal==b.terminal&&a.selector==b.selector;}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-async-private-construction-v1")return 2;
    std::map<U,std::set<U>> seen;U va,seed,kind,bias,desc,heap,reentrant,selector,point,priv,base,attr,opaque;f>>std::hex;std::size_t comparisons=0;
    while(f>>va>>seed>>kind>>bias>>desc>>heap>>reentrant>>selector>>point>>priv>>base>>attr>>opaque){
        if(seed>=16||kind>1||reentrant>1||selector>1||!seen[va].insert(seed).second||(va!=(kind?0x143d554:0x143e3e0)))return 3;
        gt403::AsyncPrivateConstructionModel::State s,w;U n;
        if(!read(f,s)||!read(f,w)||!(f>>n)||n>16)return 4;
        std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n!=1)return 4;
        std::vector<Copy> copies(n);for(auto& e:copies)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n!=1)return 4;
        std::vector<Length> lengths(n);for(auto& e:lengths)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n!=3)return 4;
        std::vector<Event> pthread(n);for(auto& e:pthread)for(auto& x:e)if(!(f>>x))return 4;
        const auto got=Execute(s,kind,bias,desc,heap,reentrant,selector,point,priv,base,attr,opaque);
        if(got.events!=events||got.copies!=copies||got.lengths!=lengths||got.pthread!=pthread||!equal(s,w)){
            std::cerr<<"async private mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;
        }
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=2||comparisons!=32)return 5;
    for(const auto& item:seen)if(item.second.size()!=16)return 5;
    std::cout<<"models=2 comparisons=32\n";
}
