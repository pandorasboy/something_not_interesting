#include "gt403/tile_lifecycle.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::TileLifecycleModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-tile-lifecycle-v1")return 2;
    std::map<U,std::set<U>> seen;U va,seed,kind;unsigned salt,fruit,mark,offset,total=0;
    f>>std::hex;
    while(f>>va>>seed>>kind>>salt>>fruit>>mark>>offset){
        if((va!=0xb6cdd8&&va!=0xb70a90)||kind!=(va==0xb6cdd8?0u:1u)||seed>=32||!seen[va].insert(seed).second||salt>65535||fruit>255||mark>1||offset>=256)return 3;
        Tile a{},want_a{};Extra b{},want_b{};
        for(auto& x:a)if(!(f>>x)||x>255)return 3;
        for(auto& x:b)if(!(f>>x)||x>255)return 3;
        for(auto& x:want_a)if(!(f>>x)||x>255)return 3;
        for(auto& x:want_b)if(!(f>>x)||x>255)return 3;
        if(kind==0)Clear(a,salt);else PlantTreeInitialized(a,b,salt,fruit,mark!=0,offset);
        if(a!=want_a||b!=want_b){std::cerr<<"mismatch "<<std::hex<<va<<" "<<seed<<"\n";return 1;}
        ++total;
    }
    if(!f.eof()||seen.size()!=2)return 3;
    for(const auto& p:seen)if(p.second.size()!=32)return 3;
    std::cout<<seen.size()<<" independent tile-lifecycle models, "<<total<<" native/compiled comparisons\n";
}
