#pragma once
#include "gt403/renderer_state.hpp"
#include <array>
#include <algorithm>
namespace gt403::GameStorageModel {
using GameStateModel::U;
using GameStateModel::Timing;
using GameStateModel::from_bits;
using GameStateModel::to_bits;
using Words=std::array<U,48>;
struct CopyResult { U count,frame,alt,cached; Words words; };
inline CopyResult VectorAssignWithinCapacity(U count,U frame,U alt,U cached,const Words& src,Words dst){
    std::copy_n(src.begin(),2*count,dst.begin());return {count,frame,alt,cached,dst};
}
inline CopyResult NoodleBowlHatUpdatePreallocated(const RendererStateModel::Input& x,U count,const Words& src,Words dst){
    auto r=RendererStateModel::GenericAvatarUpdateInitialized(x);
    return VectorAssignWithinCapacity(count,RendererStateModel::Frame(x.t.now(),x.divisor,count),r[1],r[2],src,dst);
}
inline std::array<U,2> CalulateHandPosUnrotated(bool flip,const std::array<float,8>& x){
    return {to_bits(x[0]+(x[2]+(flip?-x[6]:x[6]))*x[4]),to_bits(x[1]+(x[3]+x[7])*x[5])};
}
inline std::array<U,2> CalulateHandPosV2Unrotated(bool flip,const std::array<float,8>& x){return CalulateHandPosUnrotated(flip,x);}
inline std::array<U,9> CheckTransmulationCached(U key,U value,bool present,std::array<U,9> ids){
    if(present)for(auto& i:ids)if(i&&i==key)i=value&65535u;
    return ids;
}
}
