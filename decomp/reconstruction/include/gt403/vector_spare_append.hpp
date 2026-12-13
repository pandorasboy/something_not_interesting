#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>
namespace gt403::VectorSpareAppend {
using U=std::uint64_t;
using Bytes=std::vector<std::uint8_t>;
struct Result{std::array<U,3> layout;Bytes payload;std::array<U,4> construct;};
// Explicit constructed-element result supplied by an independent boundary.
// No real lifetime, allocation or capacity growth.
inline Result Append(U base,U source,unsigned stride,unsigned count,unsigned cap,Bytes payload,const Bytes& snapshot){
    if(!stride||stride>512||count>=cap||cap>8||payload.size()!=U(cap)*stride||snapshot.size()!=stride)
        throw std::invalid_argument("spare capacity domain");
    U end=base+U(count)*stride;
    std::copy(snapshot.begin(),snapshot.end(),payload.begin()+count*stride);
    return {{base,end+stride,base+U(cap)*stride},std::move(payload),{0x800100,end,source,stride}};
}
}
