#include "gt403/surface_construction.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::SurfaceConstructionModel;
bool read(std::istream& f,State& s){
    auto b=[&](auto& a){for(auto& x:a){unsigned v;if(!(f>>v)||v>255)return false;x=static_cast<Byte>(v);}return true;};
    return b(s.object)&&b(s.control)&&b(s.old);
}
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-surface-construction-v1")return 2;
    std::map<U,std::set<U>> seen;U va,seed,kind,size,pointee,prev,addr,surface,anim,ctrl,sent;f>>std::hex;std::size_t comparisons=0;
    while(f>>va>>seed>>kind>>size>>pointee>>prev>>addr>>surface>>anim>>ctrl>>sent){
        if(seed>=16||kind>3||!seen[va].insert(seed).second)return 3;
        State s,w;U result,n,response;
        if(!read(f,s)||!(f>>result)||!read(f,w)||!(f>>n>>response))return 4;
        const auto got=Execute(s,kind,size,pointee,prev,addr,surface,anim,ctrl,sent);
        if(got.value!=result||got.allocationSize!=n||got.allocationResponse!=response||s.object!=w.object||s.control!=w.control||s.old!=w.old){
            std::cerr<<"surface mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;
        }
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=4||comparisons!=64)return 5;
    for(const auto& item:seen)if(item.second.size()!=16)return 5;
    std::cout<<"models=4 comparisons=64\n";
}
