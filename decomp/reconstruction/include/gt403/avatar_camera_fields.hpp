#pragma once
#include <cstdint>
#include <stdexcept>
namespace gt403::avatar_camera {
using Word=std::uint64_t;
struct Memory {
    virtual ~Memory()=default;
    virtual Word load(Word address,unsigned bytes)=0;
    virtual void store(Word address,unsigned bytes,Word value)=0;
};
// Exact successful-access contracts. No C++ object extent, ABI,
// ownership, or pointer validity is implied by these raw addresses.
struct NetAvatarFields {
    static void SetTileInfoForNextPacket(Memory& m,Word self,Word a,Word b,Word c) {
        m.store(self+152,4,a);m.store(self+156,4,b);m.store(self+300,4,c);
    }
    static void SetPacketReceiever(Memory& m,Word self,Word receiver) {
        m.store(self+232,8,receiver);m.store(receiver+8,8,self);
    }
    static void SetPacketSender(Memory& m,Word self,Word sender) {
        m.store(self+240,8,sender);m.store(sender+128,8,self);
    }
    static void SetEmotionWithTime(Memory& m,Word self,Word emotion,std::uint32_t time_bits) {
        m.store(self+212,4,emotion);m.store(self+216,4,time_bits);
    }
    static void SetJumpKeyState(Memory& m,Word self,Word raw_bool) {
        m.store(self+248,1,raw_bool&1);m.store(self+205,1,raw_bool&1);
    }
};
struct AvatarDataClothing {
    static std::int64_t signed_index(Word raw) {
        const auto w=raw&0xffffffffULL;
        return static_cast<std::int64_t>(w)-((w&0x80000000ULL)?0x100000000LL:0LL);
    }
    static Word address(Word self,Word index) {
        return self+20+static_cast<Word>(signed_index(index)*2);
    }
    static std::uint16_t GetClothing(Memory& m,Word self,Word index) {
        return static_cast<std::uint16_t>(m.load(address(self,index),2));
    }
    static void SetClothing(Memory& m,Word self,Word index,Word id) {
        // Original signed upper-bound test only; negative indexes are not
        // rejected. The caller must establish successful memory access.
        if(signed_index(index)<=9)m.store(address(self,index),2,id);
    }
};
struct WorldCameraFields {
    static void GetCamWorldPos(Memory& m,Word self,Word result_address) {
        m.store(result_address,8,m.load(self+16,8));
    }
    static void copy_pair(Memory& m,Word self,Word source,unsigned offset) {
        // Preserve original sequential read/write behavior, including alias.
        m.store(self+offset,4,m.load(source,4));
        m.store(self+offset+4,4,m.load(source+4,4));
    }
    static void SetCameraTargetCentered(Memory& m,Word self,Word source) {copy_pair(m,self,source,24);}
    static void SetScreenPosOffset(Memory& m,Word self,Word source) {copy_pair(m,self,source,48);}
    static void SetCamWorldPos(Memory& m,Word self,Word source) {copy_pair(m,self,source,16);}
};
}
