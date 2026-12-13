#pragma once
#include "gt403/avatar_tree_construction.hpp"
namespace gt403::AvatarParameterizedModel {
using Model=AvatarTreeConstructionModel;
inline void Construct(Model& m,unsigned kind,Model::Address vp1,Model::Address vp2,const std::vector<Model::Pair>& pairs,std::uint32_t part,std::uint32_t item,Model::Address first,std::uint32_t count){
    if(kind!=1&&kind!=2)throw std::invalid_argument("kind");
    m.construct(kind,vp1,vp2,pairs);
    Model::write(m.receiver,0x20,part,4);Model::write(m.receiver,0x24,item,4);
    Model::write(m.receiver,0x28,(item&0x80000000u)||item>=count?0:first+Model::Address(item)*0x470,8);
}
}
