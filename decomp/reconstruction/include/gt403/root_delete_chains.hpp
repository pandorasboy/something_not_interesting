#pragma once
#include "gt403/allocator_families.hpp"
namespace gt403::RootDeleteChainsModel {
using namespace gt403::AllocatorFamiliesModel;
struct DeleteResult{Result allocator;U destructors,deletes;};
inline DeleteResult Delete(State& s,bool autoOwner,U bias,U size,U wide,U align,U type,U category,U heap,bool success,bool active,bool reentrant){
    if(success||size!=(active?56u:0u))throw std::invalid_argument("domain");
    const auto pointer=Get(s.handle,0);
    if(bool(pointer)!=active)throw std::invalid_argument("pointer");
    // RootObject delete clears only a local reference, never the owner's stored pointer.
    // The exact CriticalSection D1/D2 is a no-object-write leaf.
    const U destructors=autoOwner&&active;
    const U deletes=!autoOwner||active;
    auto r=Execute(s,3,bias,size,wide,align,type,category,heap,false,active,reentrant);
    return {r,destructors,deletes};
}
}
