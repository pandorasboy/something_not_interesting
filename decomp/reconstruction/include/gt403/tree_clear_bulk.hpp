#pragma once
#include "gt403/tree_erase_bulk.hpp"
#include <array>
namespace gt403::TreeClearBulkModel {
using namespace TreeEraseBulkModel;
using Header=std::array<std::uint8_t,64>;
inline void store(Header& b,unsigned off,U value){for(unsigned i=0;i<8;++i)b[off+i]=static_cast<std::uint8_t>(value>>(i*8));}
inline std::vector<Event> Clear(Header& b,const Links& nodes,U root,U destroy,U deallocate){
    auto events=TreeEraseBulkModel::Execute(nodes,root,true,destroy,deallocate);
    store(b,16,0);store(b,24,0x800108);store(b,32,0x800108);store(b,40,0);
    return events;
}
}
