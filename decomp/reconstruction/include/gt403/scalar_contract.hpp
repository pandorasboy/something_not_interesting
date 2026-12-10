#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>

namespace gt403::ScalarContractModel {
using Arguments=std::array<std::uint64_t,4>;
inline std::uint64_t narrow(std::uint64_t value,unsigned width){
    if(width!=8&&width!=16&&width!=32&&width!=64)throw std::invalid_argument("width");
    return width==64?value:value&((std::uint64_t{1}<<width)-1);
}
// Opaque typed storage, independent of a native object's lifetime or ABI.
inline std::uint64_t field_read(std::uint64_t value,unsigned width){return narrow(value,width);}
inline std::uint64_t field_write(const Arguments& args,unsigned source,unsigned width){
    return narrow(source==31?0:args.at(source),width);
}
inline std::uint64_t literal_return(std::uint64_t value,unsigned width){return narrow(value,width);}
inline std::uint64_t argument_return(const Arguments& args,unsigned source,unsigned width){return narrow(args.at(source),width);}
inline std::uint64_t field_address(std::uint64_t owner,std::uint64_t offset){return owner+offset;}
}
