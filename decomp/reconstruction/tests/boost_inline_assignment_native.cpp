#include "gt403/boost_inline_assignment.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::BoostInlineAssignmentModel;
template<class A> bool read(std::istream& f,A& a){for(auto& x:a){unsigned v;if(!(f>>v)||v>255)return false;x=static_cast<std::uint8_t>(v);}return true;}
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-boost-inline-assignment-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,t,u;unsigned seed,kind,alias;
    while(f>>va){
        if(!(f>>seed>>kind>>alias>>t>>u)||seed>=16||kind>2||alias>1||!seen[va].insert(seed).second)return 3;
        Buffer a{},b{},wa{},wb{};if(!read(f,a))return 4;
        if(!kind){
            std::array<std::uint8_t,24> input{},want{};
            if(!read(f,input)||!read(f,wa)||!read(f,want))return 4;
            if(alias||input!=want||(tag(a)&&tag(a)!=t))return 5;
            Assign(a,input,t);if(a!=wa)return 6;
        }else{
            if(!read(f,b)||!read(f,wa)||!read(f,wb))return 4;
            if((tag(a)&&tag(a)!=t)||(tag(b)&&tag(b)!=u))return 5;
            if(kind==1)Swap(a,alias?a:b);else Move(a,alias?a:b);
            if(a!=wa||b!=wb)return 6;
        }
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 7;
    for(const auto& item:seen)if(item.second.size()!=16)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*16<<"\n";
}
