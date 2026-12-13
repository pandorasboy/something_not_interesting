#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::DeletingWrapperBulkModel {
using U=std::uint64_t;
using Event=std::array<U,3>;
inline std::array<Event,2> DestroyThenDelete(U receiver,U destructor,U freeEndpoint){
    if(!receiver||!destructor||!freeEndpoint||destructor==freeEndpoint)throw std::invalid_argument("exact boundary domain");
    return {Event{0,destructor,receiver},Event{1,freeEndpoint,receiver}};
}
}
