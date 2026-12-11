#pragma once
#include "gt403/renderer_state.hpp"
namespace gt403::RendererExtendedModel {
using GameStateModel::U;
using GameStateModel::Timing;
using RendererStateModel::Frame;
struct Input {Timing t; U flags,count,n2,cached,divisor,action,present,link,blocked,timer,slot,item,match,posx,posy,oldframe,oldalt,vcount;std::array<U,16> words;};
using Result=std::array<U,10>;
inline Result Initial(const Input& x){return {x.oldframe,x.oldalt,x.cached,x.timer,x.oldframe,x.oldalt,x.oldalt,x.oldframe,x.oldframe,x.oldalt};}
inline void Base(const Input& x,Result& r){
    const RendererStateModel::Input base{x.t,x.flags,x.count,x.n2,x.cached,x.divisor,x.action,x.present,0,0,0,x.timer,0,x.oldframe,x.oldalt,0};
    auto b=RendererStateModel::GenericAvatarUpdateInitialized(base);r[0]=b[0];r[1]=b[1];r[2]=b[2];
}
inline void Check(const Input& x,Result& r){
    const U diff=x.t.now()-x.timer;
    if(!x.present||!x.link||x.blocked||x.item!=x.match)return;
    if(x.timer&&(diff>=0x80000000u||diff<200u))return;
    r[4]=x.posx;r[5]=x.posy;r[6]=r[7]=0x3f800000u;
}
inline Result DoomStaffCheckPositionReset(const Input& x){auto r=Initial(x);Check(x,r);return r;}
inline Result DoomStaffUpdateInitialized(const Input& x){auto r=Initial(x);Base(x,r);Check(x,r);r[3]=x.t.now();return r;}
inline Result SombreroAssaultGetFrame(const Input& x){auto r=Initial(x);if(x.link){r[8]=x.posx;r[9]=x.posy;}else{auto i=Frame(x.t.now(),x.divisor,x.vcount);r[8]=x.words[2*i];r[9]=x.words[2*i+1];}return r;}
inline Result FishTankHeadUpdate(const Input& x){auto r=Initial(x);Base(x,r);r[2]=x.vcount;r[0]=Frame(x.t.now(),x.divisor,x.vcount);return r;}
inline Result GatotkacaGauntletsUpdateAction4(const Input& x){auto r=Initial(x);r[0]=Frame(x.t.now(),x.divisor,x.count);return r;}
}
