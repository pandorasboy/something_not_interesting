#pragma once
#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
namespace gt403::RendererCanEffectsModel {
using U=std::uint64_t;
struct Node {std::int32_t key; U left,right;};
using Tree=std::map<U,Node>;
inline bool IsBed(std::uint32_t item){
    switch(item){case 0x118:case 0x4e8:case 0x1810:case 0x191a:case 0x2350:case 0x261c:case 0x2a38:return true;default:return false;}
}
inline bool CanRender(std::uint32_t flags0,std::uint32_t flags1,unsigned visibility,
    unsigned pose,std::uint32_t item,U root,const Tree& tree){
    if((flags1&(0x40u|0x9c0c00u|0x200000u))||(flags0&0x80000u)||(visibility&1u))return false;
    U candidate=0;std::set<U> seen;
    while(root){
        if(!seen.insert(root).second||seen.size()>tree.size())throw std::invalid_argument("invalid tree");
        const auto& n=tree.at(root);
        if(n.key<7)root=n.right;else{candidate=root;root=n.left;}
    }
    if(candidate&&tree.at(candidate).key==7)return false;
    return !(pose==9&&IsBed(item));
}
}
