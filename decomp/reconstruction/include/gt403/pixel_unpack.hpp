#pragma once
#include "gt403/immutable_fp_methods.hpp"
namespace gt403::pixel_unpack {
using namespace gt403::immutable_fp;
enum class Kind { unorm,snorm,signed_integer,unsigned_integer };
inline float channel(Word w,unsigned width,Kind kind,std::uint32_t& s){
    const bool uns=kind==Kind::unorm||kind==Kind::unsigned_integer;
    auto f=int_float(w,width,uns,s);
    if(kind==Kind::unorm) {
        const auto scale=width==8?0x3b808081U:width==16?0x37800080U:width==24?0x33800000U:width==10?0x3a802008U:0x3eaaaaabU;
        f=mul(f,value<float>(scale),s);
    }else if(kind==Kind::snorm){
        f=mul(f,value<float>(width==8?0x3c010204U:0x38000100U),s);
        if(f< -1.0f)f=-1.0f;
    }
    return f;
}
struct PixelUnpackModel {
    static float component(Memory& m,Word src,unsigned bytes,Kind kind,std::uint32_t& s){
        return channel(m.load(src,bytes),bytes*8,kind,s);
    }
    static void A8(Memory& m,Word dst,Word src,std::uint32_t& s){
        auto a=component(m,src,1,Kind::unorm,s);
        for(unsigned i=0;i<4;++i)write(m,dst+4*i,a);
    }
    static void R(Memory& m,Word dst,Word src,unsigned bytes,Kind kind,std::uint32_t& s){
        auto a=component(m,src,bytes,kind,s);
        m.store(dst+4,4,0);m.store(dst+8,4,0);
        write(m,dst,a);m.store(dst+12,4,0x3f800000);
    }
    static void Rg(Memory& m,Word dst,Word src,unsigned bytes,Kind kind,std::uint32_t& s){
        // 16-bit pair forms load both components before writing; byte
        // forms interleave the first output and second input read.
        auto a=component(m,src,bytes,kind,s);
        if(bytes!=1&&bytes!=2)throw std::runtime_error("unsupported component width");
        float b=0;
        if(bytes==2)b=component(m,src+2,2,kind,s);
        write(m,dst,a);
        if(bytes==1)b=component(m,src+1,1,kind,s);
        write(m,dst+4,b);m.store(dst+8,8,0x3f80000000000000ULL);
    }
    static void Rgb(Memory& m,Word dst,Word src,Kind kind,std::uint32_t& s){
        write(m,dst,component(m,src,1,kind,s));
        write(m,dst+4,component(m,src+1,1,kind,s));
        auto c=component(m,src+2,1,kind,s);
        m.store(dst+12,4,0x3f800000);write(m,dst+8,c);
    }
    static void Rgba(Memory& m,Word dst,Word src,bool bgra,Kind kind,std::uint32_t& s){
        for(unsigned i=0;i<4;++i){
            unsigned j=bgra&&i<3?2-i:i;
            write(m,dst+4*i,component(m,src+j,1,kind,s));
        }
    }
    static void Rgb10A2(Memory& m,Word dst,Word src,std::uint32_t& s){
        auto w=m.load(src,4);
        for(unsigned i=0;i<4;++i){
            const auto width=i==3?2U:10U;
            write(m,dst+i*4,channel((w>>(10*i))&((1U<<width)-1),width,Kind::unorm,s));
        }
    }
    static void R24(Memory& m,Word dst,Word src,bool green,std::uint32_t& s){
        auto a=m.load(src,1),b=m.load(src+1,1),c=m.load(src+2,1);
        auto f=channel(a|(b<<8)|(c<<16),24,Kind::unorm,s);
        if(!green){
            m.store(dst+4,4,0);m.store(dst+8,4,0);write(m,dst,f);m.store(dst+12,4,0x3f800000);
        }else{
            write(m,dst,f);write(m,dst+4,component(m,src+3,1,Kind::unorm,s));
            m.store(dst+8,8,0x3f80000000000000ULL);
        }
    }
};
}
