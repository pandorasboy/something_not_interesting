#include "gt403/background_tile_geometry.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::BackgroundTileGeometry;
int main(int argc,char** argv){
    if(argc!=2)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-background-tile-geometry-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;
    U va;unsigned seed,kind;
    auto read=[&](Bytes& b){for(auto& x:b){unsigned v;if(!(f>>v)||v>255)return false;x=std::uint8_t(v);}return true;};
    while(f>>va){
        if(!(f>>seed>>kind)||seed>=32||!seen[va].insert(seed).second||
           !((va==0xe61448&&kind==0)||(va==0xde7338&&kind==1)||(va==0xda4df4&&kind==2)))return 3;
        if(!kind){
            std::uint32_t tick,t,d,x,y;
            if(!(f>>tick>>t>>d>>x>>y))return 4;
            std::int32_t signed_tick;std::memcpy(&signed_tick,&tick,4);
            Bytes obj(0x450),want(0x450);
            if(!read(obj)||!read(want))return 5;
            Parallax(obj,signed_tick,from_bits(t),from_bits(d),from_bits(x),from_bits(y));
            if(obj!=want){std::cerr<<"parallax mismatch "<<seed<<"\n";return 6;}
        }else{
            unsigned w,h;U base,want;std::uint32_t mul,ax,ay,bx,by;
            if(!(f>>w>>h>>base>>mul>>ax>>ay>>bx>>by>>want))return 7;
            auto got=Tile(kind,w,h,base,from_bits(mul),from_bits(ax),from_bits(ay),from_bits(bx),from_bits(by));
            if(got!=want){std::cerr<<"tile mismatch "<<va<<" "<<seed<<"\n";return 8;}
        }
    }
    if(!f.eof()||seen.size()!=3)return 9;
    for(const auto& item:seen)if(item.second.size()!=32)return 10;
    std::cout<<"96 native/compiled background and tile geometry comparisons passed\n";
}
