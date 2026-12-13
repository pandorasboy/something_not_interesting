#include "gt403/avatar_parameterized.hpp"
#include <fstream>
#include <iostream>
#include <string>

using Model=gt403::AvatarTreeConstructionModel;
static bool read_bytes(std::istream& in, Model::Bytes& b) {
    for(auto& x:b) { unsigned v; if(!(in>>v)||v>255)return false; x=std::uint8_t(v); }
    return true;
}
static bool compare(std::istream& in,const Model::Bytes& b) {
    for(auto x:b) {unsigned v;if(!(in>>v)||v!=x)return false;}
    return true;
}
int main(int argc,char** argv) {
    if(argc!=2)return 1;
    std::ifstream in(argv[1]);std::string magic;
    if(!(in>>magic)||magic!="gt403-avatar-parameterized-v1")return 2;
    in>>std::hex;
    std::array<unsigned,3> counts{};
    constexpr std::array<unsigned,3> roots{0,0xfcf5c8,0xff0770};
    unsigned va,seed,kind,n;
    while(in>>va) {
        Model m{};Model::Address vp1,vp2;
        if(!(in>>seed>>kind>>n>>m.object>>m.first_node>>vp1>>vp2)||kind==0||kind>=3||va!=roots[kind]||seed!=counts[kind]||n>9)return 3;
        std::uint32_t part,item,total;Model::Address first;
        if(!(in>>part>>item>>first>>total))return 3;
        std::vector<Model::Pair> pairs;
        for(unsigned i=0;i<n;++i) {
            std::uint32_t k,v; if(!(in>>k>>v))return 4;
            std::int32_t signed_key;std::memcpy(&signed_key,&k,sizeof k);
            pairs.emplace_back(signed_key,v);
        }
        m.receiver.resize(0x160);if(!read_bytes(in,m.receiver))return 5;
        for(auto& b:m.nodes){b.resize(40);if(!read_bytes(in,b))return 5;}
        gt403::AvatarParameterizedModel::Construct(m,kind,vp1,vp2,pairs,part,item,first,total);
        bool ok=compare(in,m.receiver);
        for(const auto& b:m.nodes)ok=ok&&compare(in,b);
        if(!ok){std::cerr<<"mismatch "<<std::hex<<va<<" seed "<<seed<<'\n';return 6;}
        ++counts[kind];
    }
    if(!in.eof()||counts!=std::array<unsigned,3>{0,32,32})return 7;
    std::cout<<"models=2 comparisons=64\n";
}
