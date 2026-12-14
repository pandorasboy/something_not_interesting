#include "gt403/jump_frame_vectors.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
using namespace gt403::JumpFrameVectorModel;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-jump-frame-vectors-v1")return 2;
    f>>std::hex;std::map<U,std::set<U>> seen;U va,seed,out,fresh,n,ret;
    auto read=[&](auto& seq){for(auto& x:seq)if(!(f>>x))return false;return true;};
    while(f>>va){
        if(!(f>>seed>>out>>fresh)||seed>=32||!out||!fresh||!seen[va].insert(seed).second)return 3;
        std::array<U,8> literal{},heap{},want_frames{};std::array<U,24> initial{},want{};
        if(!read(literal)||!read(initial)||!read(heap)||!read(want)||!read(want_frames)||!(f>>n>>ret)||n!=8||ret!=fresh)return 4;
        auto got=Build(fresh,literal);
        for(unsigned i=0;i<24;++i)if(want[i]!=((got.pointers[i/8]>>(8*(i%8)))&255))return 5;
        if(got.frames!=want_frames)return 6;
    }
    if(!f.eof()||seen.size()!=std::stoull(argv[2]))return 7;
    for(const auto& item:seen)if(item.second.size()!=32)return 8;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
