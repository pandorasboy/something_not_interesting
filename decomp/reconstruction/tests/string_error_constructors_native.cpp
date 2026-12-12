#include "gt403/string_error_constructors.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::StringErrorConstructorsModel;
bool read(std::istream& f,StringState& s){
    for(auto p:{&s.allocator.globals,&s.allocator.counter,&s.allocator.node,&s.allocator.payload,&s.allocator.handle,&s.source,&s.empty,&s.terminal,&s.selector})for(auto& x:*p)if(!(f>>x)||x>255)return false;
    return true;
}
bool equal(const StringState& a,const StringState& b){
    return a.allocator.globals==b.allocator.globals&&a.allocator.counter==b.allocator.counter&&a.allocator.node==b.allocator.node&&a.allocator.payload==b.allocator.payload&&a.allocator.handle==b.allocator.handle&&a.source==b.source&&a.empty==b.empty&&a.terminal==b.terminal&&a.selector==b.selector;
}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-string-error-constructors-v1")return 2;
    std::map<U,std::set<U>> seen;U va,seed,kind,bias,length,nullSource,heap,reentrant,selector,point,sourceAt;f>>std::hex;std::size_t comparisons=0;
    while(f>>va>>seed>>kind>>bias>>length>>nullSource>>heap>>reentrant>>selector>>point>>sourceAt){
        if(seed>=16||kind>1||nullSource>1||reentrant>1||selector>1||!seen[va].insert(seed).second)return 3;
        StringState s,w;if(kind){s.source.resize(4);w.source.resize(4);}U n;
        if(!read(f,s)||!read(f,w)||!(f>>n)||n>8)return 4;
        std::vector<Event> events(n);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n>1)return 4;
        std::vector<Copy> copies(n);for(auto& e:copies)for(auto& x:e)if(!(f>>x))return 4;
        if(!(f>>n)||n>1)return 4;
        std::vector<Length> lengths(n);for(auto& e:lengths)for(auto& x:e)if(!(f>>x))return 4;
        const auto got=Execute(s,kind,bias,length,nullSource,heap,reentrant,selector,point,sourceAt);
        if(got.events!=events||got.copies!=copies||got.lengths!=lengths||!equal(s,w)){
            std::cerr<<"String/ErrorDetails mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;
        }
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=2||comparisons!=32)return 5;
    for(const auto& item:seen)if(item.second.size()!=16)return 5;
    std::cout<<"models=2 comparisons=32\n";
}
