#pragma once
#include "gt403/avatar_camera_fields.hpp"
namespace gt403::avatar_state {
using avatar_camera::Memory;
using avatar_camera::Word;
struct AvatarStateModel {
    static void AddNetworkFlag(Memory& m,Word self,Word mask) {
        if(m.load(self+232,8)==0)m.store(self+252,4,m.load(self+252,4)|mask);
    }
    static void SetFlagMay2019(Memory& m,Word self,Word mask,Word enable) {
        // Preserve the two different source offsets, not a presumed field.
        if(enable&1)m.store(self+320,4,m.load(self+316,4)|mask);
        else m.store(self+320,4,m.load(self+320,4)&~mask);
    }
    static void SetSecurityStates(Memory& m,Word self,Word first,Word second) {
        m.store(self+297,1,first&1);m.store(self+298,1,second&1);
    }
    static void SetCharacterExtraMods(Memory& m,Word self,Word source) {
        auto x=m.load(source,1);
        m.store(self+344,1,x);
        m.store(self+345,1,x&1);
        m.store(self+346,1,(x>>1)&1);
        m.store(self+352,1,(x>>2)&1);
    }
    static Word IsTransformed(Memory& m,Word self) {
        if(m.load(self+318,1)&8)return 1;
        auto flags=m.load(self+320,4);
        return (flags&0x003c0440U)?1:((flags>>23)&1);
    }
    static Word GetClothingItems(Word self,Word alternate) {
        return self+((alternate&1)?540:558);
    }
    static void Smell(Memory& m,Word self,bool good) {
        if(m.load(self+548,2)==3050)return;
        if(m.load(self+540,2)==4652)return;
        m.store(self+212,8,0x3f00000000000000ULL|(good?1ULL:3ULL));
    }
    static void copy_word(Memory& m,Word dst,Word src,unsigned bytes) {
        m.store(dst,bytes,m.load(src,bytes));
    }
    static void copy_vector(Memory& m,Word dst,Word src) {
        // Snapshot all sixteen bytes before either store, as LDR/STR Q.
        const auto lo=m.load(src,8),hi=m.load(src+8,8);
        m.store(dst,8,lo);m.store(dst+8,8,hi);
    }
    static void AssignData(Memory& m,Word self,Word source) {
        if(self==source)return;
        copy_word(m,self+8,source+8,8);
        copy_word(m,self+16,source+16,4);
        copy_word(m,self+40,source+40,8);
        copy_word(m,self+48,source+48,4);
        copy_word(m,self+36,source+36,2);
        copy_vector(m,self+20,source+20);
    }
    static void GetClothingSetAsUint16(Memory& m,Word self,Word out) {
        copy_word(m,out+16,self+36,2);
        copy_vector(m,out,self+20);
    }
    static void SetClothingSetWithItemIDs(Memory& m,Word self,Word source) {
        copy_word(m,self+36,source+16,2);
        copy_vector(m,self+20,source);
    }
};
}
