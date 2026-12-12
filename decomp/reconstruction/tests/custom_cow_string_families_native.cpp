#include "gt403/custom_cow_string_families.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::CustomCowStringFamiliesModel;
bool read(std::istream& f,State& s){
    auto bytes=[&](auto& a){for(auto& x:a){unsigned v;if(!(f>>v)||v>255)return false;x=static_cast<Byte>(v);}return true;};
    return bytes(s.object)&&bytes(s.source)&&bytes(s.representation);
}
int main(int argc,char**argv){
    if(argc!=2)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-custom-cow-string-families-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va;
    std::size_t comparisons=0;
    while(f>>va){
        unsigned seed,kind,selector;U sentinel,ordinary,rep,point;
        if(!(f>>seed>>kind>>sentinel>>ordinary>>rep>>point>>selector)||seed>=16||selector>1||!seen[va].insert(seed).second)return 3;
        State s,w;U result;
        if(!read(f,s)||!(f>>result)||!read(f,w))return 4;
        auto got=Execute(s,kind,sentinel,ordinary,rep,point,selector);
        if(got!=result||s.object!=w.object||s.source!=w.source||s.representation!=w.representation){std::cerr<<"COW mismatch "<<std::hex<<va<<" seed "<<seed<<"\n";return 5;}
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=6||comparisons!=96)return 6;
    for(const auto& item:seen)if(item.second.size()!=16)return 7;
    std::cout<<"models=6 comparisons=96\n";
}
