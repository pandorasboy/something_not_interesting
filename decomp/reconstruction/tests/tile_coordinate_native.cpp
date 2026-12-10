#include "gt403/tile_coordinate.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <tuple>

using namespace gt403::TileCoordinateModel;
int main(int argc,char** argv){
    if(argc!=2)return 2;
    std::ifstream f(argv[1]);std::string magic;
    if(!std::getline(f,magic)||magic!="gt403-tile-coordinate-v1")return 2;
    const std::map<unsigned,unsigned> kinds={{0x10ad49c,0},{0x11a7cb0,0},{0x11d17cc,0},{0x10adf18,1},{0x11a8650,1},{0x11d1dd0,1},{0x10ae0a0,2},{0x11a8a6c,2}};
    unsigned va,seed,width,x,y,null,mode;std::int32_t idx;std::int64_t a,b;
    std::set<std::tuple<unsigned,unsigned,unsigned,int,unsigned,unsigned,unsigned,unsigned>> seen;
    std::map<unsigned,unsigned> counts;
    while(f>>va>>seed>>width>>idx>>x>>y>>null>>mode>>a>>b){
        if(!kinds.count(va)||seed>1||width==0||width>255||x>255||y>255||null>1||mode>6||
           !seen.emplace(va,seed,width,idx,x,y,null,mode).second)return 2;
        std::int64_t actual_a,actual_b=0;
        if(kinds.at(va)==0){auto p=position(idx,static_cast<std::int32_t>(width));actual_a=p.x;actual_b=p.y;}
        else{
            std::optional<Coordinates> t;
            if(!null)t=Coordinates{static_cast<std::uint8_t>(x),static_cast<std::uint8_t>(y)};
            if(kinds.at(va)==1)actual_a=index(t,width);
            else{
                constexpr std::int32_t offsets[7][3]={{0,0,0},{-2,0,2},{0,2,4},{-4,-2,0},{1,3,5},{-3,-1,1},{-5,-3,-1}};
                std::array<Entry,3> entries{};
                auto key=static_cast<std::int32_t>(width*y+x);
                for(unsigned i=0;i<3;++i)entries[i]={key+offsets[mode][i],101+i};
                actual_a=lookup(t,width,entries,mode==0);
            }
        }
        if(actual_a!=a||actual_b!=b){std::cerr<<"tile mismatch "<<std::hex<<va<<std::dec<<" mode "<<mode<<"\n";return 1;}
        ++counts[va];
    }
    if(!f.eof()||seen.size()!=1042||counts.size()!=kinds.size())return 2;
    for(auto p:counts)if(p.second!=(kinds.at(p.first)==0?72u:kinds.at(p.first)==1?50u:338u))return 2;
    std::cout<<seen.size()<<" direct native/compiled C++ tile coordinate cases passed\n";
}
