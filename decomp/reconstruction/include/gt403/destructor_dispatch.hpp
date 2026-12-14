#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::DestructorDispatch {
using U=std::uint64_t;
using Event=std::array<U,2>;
// Normal-return call dispatch only, not destruction of pointees or members.
inline std::vector<Event> Apply(unsigned kind,U receiver,U pointee,U first,U second) {
    switch(kind) {
        case 0: return pointee?std::vector<Event>{{first,pointee},{second,pointee}}:std::vector<Event>{};
        case 1:return {{first,receiver+16},{second,receiver}};
        case 2:return {{first,receiver+8},{second,receiver}};
        case 3:return {{first,receiver+32},{second,receiver+8}};
        default:throw std::invalid_argument("kind");
    }
}
}
