#include "gt403/typed_async_storage.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::TypedAsyncStorageModel;
bool read(std::istream& f,State& s){for(auto& x:s){unsigned v;if(!(f>>v)||v>255)return false;x=static_cast<std::uint8_t>(v);}return true;}
int main(int argc,char**argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-typed-async-storage-v1")return 2;
    std::map<U,std::set<U>> seen;std::array<U,6> counts{};U va,seed,kind,point;f>>std::hex;std::size_t comparisons=0;
    while(f>>va>>seed>>kind>>point){
        if(seed>=16||kind<3||kind>5||!seen[va].insert(seed).second)return 3;
        ++counts[kind];State s,w;if(!read(f,s)||!read(f,w))return 4;
        Construct(s,kind,point);
        if(s!=w){std::cerr<<"storage mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
        ++comparisons;
    }
    if(!f.eof()||seen.size()!=44||comparisons!=704||counts[3]!=496||counts[4]!=16||counts[5]!=192)return 5;
    for(const auto& item:seen)if(item.second.size()!=16)return 5;
    std::cout<<"models=44 comparisons=704\n";
}
