#include "gt403/render_snapshot_adapters.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::RenderSnapshotAdapters;
int main(int argc,char** argv){
    if(argc!=2)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-render-snapshot-adapters-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;
    U va;unsigned seed,kind;
    while(f>>va){
        if(!(f>>seed>>kind)||seed>=64||!seen[va].insert(seed).second||
           !((va==0xdf1d4c&&kind==0)||(va==0xde5d04&&kind==1)))return 3;
        if(!kind){
            unsigned external,check,first,second,face,flags,sleep,gate;U want,calls;
            if(!(f>>external>>check>>first>>second>>face>>flags>>sleep>>gate>>want>>calls))return 4;
            auto got=Classify(external!=0,check!=0,first,second,face,flags,sleep,gate);
            if(got.value!=want||got.calls!=calls)return 5;
        }else{
            unsigned n,cap;U ptr;std::array<U,12> initial{},want{};std::array<U,3> layout{};
            if(!(f>>n>>cap>>ptr))return 6;
            for(auto& x:initial)if(!(f>>x))return 7;
            for(auto& x:layout)if(!(f>>x))return 8;
            for(auto& x:want)if(!(f>>x))return 9;
            if(Append(initial,0xa00100,n,cap,ptr)!=layout||initial!=want)return 10;
        }
    }
    if(!f.eof()||seen.size()!=2)return 11;
    for(const auto& item:seen)if(item.second.size()!=64)return 12;
    std::cout<<"128 native/compiled render snapshot adapter comparisons passed\n";
}
