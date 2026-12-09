#pragma once
#include "gt403/avatar_camera_fields.hpp"
namespace gt403::world_state {
using avatar_camera::Memory;
using avatar_camera::Word;
struct WorldStateModel {
    static void OnRemoveStorageBoxExtreme(Memory& m,Word self) {
        const auto count=static_cast<std::uint32_t>(m.load(self+372,4));
        // SUBS followed by B.LT: signed comparison accounts for overflow.
        if(count!=0 && count<=0x7fffffffU)m.store(self+372,4,count-1U);
    }
    static void OnRemoveLock(Memory& m,Word self,Word tile) {
        const auto count=static_cast<std::uint32_t>(m.load(self+392,4));
        const auto old=m.load(self+384,8);
        m.store(self+392,4,count-1U);
        if(old==tile)m.store(self+384,8,0);
    }
    static Word GetActiveWeatherType(Memory& m,Word self) {
        const auto active=m.load(self+224,2);
        return active?active:m.load(self+220,2);
    }
    static void MagplantCount(Memory& m,Word self,bool increment) {
        const auto count=static_cast<std::uint32_t>(m.load(self+820,4));
        m.store(self+816,1,1);
        m.store(self+820,4,increment?count+1U:count-1U);
    }
};
}
