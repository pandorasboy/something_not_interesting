#pragma once
#include "gt403/tree_create_bulk.hpp"
namespace gt403::TreeCloneBulkModel {
using namespace TreeCreateBulkModel;
inline Result Clone(Bytes& node,const Bytes& source,unsigned color,U addr,U allocate,U copy){
    if(color>1)throw std::invalid_argument("color");
    auto r=Execute(node,source,false,addr,allocate,copy);
    node[0]=static_cast<std::uint8_t>(color);std::fill_n(node.begin()+1,3,0);
    std::fill_n(node.begin()+16,16,0);
    return r;
}
}
