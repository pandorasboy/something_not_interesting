#pragma once
#include "gt403/game_state.hpp"
#include <array>
namespace gt403::RendererStateModel {
using GameStateModel::U;
using GameStateModel::Timing;
struct Input {Timing t; U flags,count,n2,cached,divisor,action,present,moving,ground,blocked,timer,index,oldframe,oldalt,protocol;};
using Result=std::array<U,9>;
inline U Frame(U tick,U divisor,U count){U x=divisor?tick/divisor:0;return count?x%count:x;}
inline Result Initial(const Input& x){return {x.oldframe,x.oldalt,x.cached,x.timer,x.timer,x.index,0,x.oldalt,0};}
inline Result GenericAvatarUpdateInitialized(const Input& x){
    auto r=Initial(x);
    if(x.flags&1u){if(!r[2])r[2]=x.count;if(r[2]&&r[2]<0x80000000u)r[0]=Frame(x.t.now(),x.divisor,r[2]);}
    if(x.flags&32u)r[1]=Frame(x.t.now(),x.divisor,x.n2);
    return r;
}
inline Result CoveredCapeUpdate(const Input& x){
    auto r=GenericAvatarUpdateInitialized(x);
    if(x.present){if(x.action||x.moving||!x.ground)r[3]=0;else if(!x.timer)r[3]=x.t.now();}
    return r;
}
inline Result PineapplePizzaPaddleUpdate(const Input& x){
    auto r=GenericAvatarUpdateInitialized(x);
    if(x.present){if(x.action)r[4]=0;else if(!x.timer)r[4]=x.t.now();if(r[5]>=x.count)r[5]=0;r[0]=r[5];}
    return r;
}
inline Result SuperSantasSackUpdate(const Input& x){auto r=GenericAvatarUpdateInitialized(x);r[0]=x.action==4?(x.t.now()/200)%3:0;return r;}
inline Result MagebladeUpdate(const Input& x){if(!x.present)return Initial(x);auto r=GenericAvatarUpdateInitialized(x);if(x.count)r[0]=Frame(x.t.now(),x.divisor,x.count);return r;}
inline Result AllYouCanEatBibGetCachedState(const Input& x){auto r=Initial(x);r[8]=1;return r;}
inline Result AllYouCanEatBibUpdateCached(const Input& x){return Initial(x);}
inline Result PveNpcUpdateFresh(const Input& x){auto r=Initial(x);if(x.protocol>=999999u&&x.protocol<0x80000000u)r[6]=r[7]=x.t.now();return r;}
}
