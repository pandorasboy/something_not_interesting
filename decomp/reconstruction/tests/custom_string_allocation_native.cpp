#include "gt403/custom_string_allocation.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::CustomStringAllocationModel;
bool read(std::istream& f,StringState& s){
    for(auto p:{&s.allocator.globals,&s.allocator.counter,&s.allocator.node,&s.allocator.payload,&s.allocator.handle,&s.source,&s.empty,&s.terminal})for(auto& x:*p)if(!(f>>x)||x>255)return false;
    return true;
}
bool equal(const StringState& a,const StringState& b){
    return a.allocator.globals==b.allocator.globals&&a.allocator.counter==b.allocator.counter&&a.allocator.node==b.allocator.node&&a.allocator.payload==b.allocator.payload&&a.allocator.handle==b.allocator.handle&&a.source==b.source&&a.empty==b.empty&&a.terminal==b.terminal;
}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-custom-string-allocation-v1")return 2;
    std::map<U,std::set<U>> seen;U va,seed,kind,bias,length,old,capacity,heap,reentrant;f>>std::hex;std::size_t comparisons=0;
    while(f>>va>>seed>>kind>>bias>>length>>old>>capacity>>heap>>reentrant){
        if(seed>=16||kind>5||reentrant>1||!seen[va].insert(seed).second)return 3;
        StringState s,w;U result,n;
        if(!read(f,s)||!(f>>result)||!read(f,w)||!(f>>n)||n>4)return 4;
        std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n>1)return 4;
        std::vector<Copy> copies(n);for(auto& e:copies)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n>1)return 4;
        std::vector<Length> lengths(n);for(auto& e:lengths)for(auto& x:e)if(!(f>>x))return 4;
        const auto got=Execute(s,kind,bias,length,old,capacity,heap,reentrant);
        if(got.value!=result||got.events!=events||got.copies!=copies||got.lengths!=lengths||!equal(s,w)){
            std::cerr<<"string allocation mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;
        }
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=6||comparisons!=96)return 5;
    for(const auto& item:seen)if(item.second.size()!=16)return 5;
    std::cout<<"models=6 comparisons=96\n";
}
