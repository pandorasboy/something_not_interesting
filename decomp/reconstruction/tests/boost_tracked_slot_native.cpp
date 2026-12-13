#include "gt403/boost_tracked_slot.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::BoostTrackedSlotModel;
template<class A> bool read(std::istream& f,A& a){for(auto& x:a){unsigned v;if(!(f>>v)||v>255)return false;x=static_cast<std::uint8_t>(v);}return true;}
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-boost-tracked-slot-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,tag,track,ctrl,heap;unsigned seed,n;
    while(f>>va){
        if(!(f>>seed>>tag>>track>>ctrl>>heap)||seed>=16||!seen[va].insert(seed).second)return 3;
        Bytes<64> obj{},want{};Bytes<24> source{},node{},wn{};Bytes<32> tracked{},control{},wc{};
        if(!read(f,obj)||!read(f,source)||!read(f,tracked)||!read(f,control)||!read(f,node)||!read(f,want)||!read(f,wc)||!read(f,wn)||!(f>>n))return 4;
        if(Construct(obj,source,tracked,control,node,tag,track,ctrl,heap)!=n||obj!=want||control!=wc||node!=wn)return 5;
    }
    if(!f.eof()||seen.size()!=std::stoull(argv[2]))return 6;
    for(const auto& item:seen)if(item.second.size()!=16)return 7;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*16<<"\n";
}
