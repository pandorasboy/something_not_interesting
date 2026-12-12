#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
namespace gt403::ScalarStateDisposeModel {
using U=std::uint64_t;
using Bytes=std::array<unsigned,256>;
using Stores=std::array<std::array<U,2>,2>;
inline U Load(const Bytes& a,U o){U v=0;for(U i=0;i<8;++i)v|=U(a.at(o+i))<<(8*i);return v;}
inline void Put(Bytes& a,U o,U v){for(U i=0;i<8;++i)a.at(o+i)=unsigned((v>>(8*i))&255);}
inline U DestroyState(Bytes& a,U base,U field,U count,const Stores& stores){
 if(count<1||count>2||base!=16||field==0||field%8||base+field+8>a.size())throw std::invalid_argument("state domain");
 U owned=Load(a,base+field);
 for(U i=0;i<count;++i){if(stores[i][0]==field||stores[i][0]%8||base+stores[i][0]+8>a.size())throw std::invalid_argument("store domain");Put(a,base+stores[i][0],stores[i][1]);}
 return owned;
}
inline U DisposeEmbedded(Bytes& a,U field,U count,const Stores& stores){return DestroyState(a,16,field,count,stores);}
}
