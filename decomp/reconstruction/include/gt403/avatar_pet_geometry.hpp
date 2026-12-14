#pragma once
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <vector>
namespace gt403 {
struct AvatarPetGeometryModel {
    using U=std::uint64_t;
    using Event=std::array<U,4>;
    struct Vec {float x,y;};
    struct Result {Vec position;std::vector<Event> events;};
    static constexpr U Edge=0xfcfa2c,Sitting=0xfcfc64,Pet=0xe6cee0;
    static constexpr U Data=0xa00100,Tile=0xd00100,Net=0xe00100,Map=0xf00100;
    static std::uint32_t bits(float v) {std::uint32_t x;std::memcpy(&x,&v,4);return x;}
    static float as_float(U n) {auto x=static_cast<std::uint32_t>(n);float v;std::memcpy(&v,&x,4);return v;}
    static bool is_bed(U id) {
        switch(id) {case 0x118:case 0x4e8:case 0x1810:case 0x191a:case 0x2350:case 0x261c:case 0x2a38:return true;default:return false;}
    }
    static Result evaluate(const std::array<U,35>& a) {
        const U root=a[0],flag=a[2],face=a[3],action=a[4],bed=a[5],item=a[6],tx=a[7],count=a[9],present=a[10],collision=a[11],avatarflag=a[12];
        const float px=as_float(a[13]),py=as_float(a[14]),dx=as_float(a[15]),dy=as_float(a[16]),ax=as_float(a[17]),ay=as_float(a[18]),origin=as_float(a[19]);
        const float l=as_float(a[20]),t=as_float(a[21]),r=as_float(a[22]),b=as_float(a[23]),scale=as_float(a[24]),petx=as_float(a[25]),pety=as_float(a[26]),prevx=as_float(a[27]),prevy=as_float(a[28]);
        const float grid=as_float(a[29]),recip=as_float(a[30]),pcx=as_float(a[31]),pcy=as_float(a[32]),lcx=as_float(a[33]),lcy=as_float(a[34]);
        Result out{{0,0},{}};
        if(root==Edge) {
            bool sleeping=action==9&&is_bed(bed);
            out.position={dx,dy};
            if(flag||sleeping) {
                out.position={ax-px,ay-py};
                if(bed==0x644||sleeping) {
                    out.events.push_back({0xde7338,Data,0,Tile});
                    out.position={float(tx)*grid+16.0f-origin,out.position.y-4.0f};
                }
            }
        } else if(root==Sitting) {
            const float cx=float(static_cast<std::int32_t>((l+r)*0.5f*recip))*grid;
            const float cy=float(static_cast<std::int32_t>((t+b)*0.5f*recip))*grid+(b-t)*0.5f;
            out.position={scale*float(10-8*static_cast<int>(face))+((r-l)*0.5f+cx),cy-2.0f+10.0f};
            out.events={{0xda4df4,Net,0,Tile},{0xb6f83c,Tile,0,item}};
            const int sign=face?-1:1;
            switch(item&0xffff) {
                case 0x28c:out.position.x+=float(-6*sign);break;
                case 0x640:out.position.x+=float(-5*sign);out.position.y+=2;break;
                case 0x2a90:case 0x2d08:out.position.x+=float(-3*sign);out.position.y+=8;break;
                case 0xda:case 0x814:case 0x1160:case 0x1e3a:case 0x2306:case 0x23a8:out.position.y+=1;break;
                // MOVK #5 replaces the complete low halfword; bit 12 is clear.
                case 0x1142:case 0x1812:case 0x1814:case 0x183e:case 0x2cfc:out.position.y+=2;break;
                case 0x23ec:out.position.y+=5;break;
                case 0x18b4:case 0x2fa6:out.position.y+=6;break;
                case 0x2b30:out.position.y-=7;break;
                default:break;
            }
        } else if(root==Pet) {
            out.position={px,py};
            if(flag) {
                const float sign=face?-1.0f:1.0f;
                const Vec fallback{px-pcx*sign,py-pcy*sign};
                if(std::sqrt(petx*petx+pety*pety)<=0.0f)out.position=fallback;
                else {
                    out.position={px-(petx+pcx)*sign,py-(pety+pcy)*sign};
                    if(count) {
                        float x=out.position.x-prevx,y=out.position.y-prevy;
                        if(std::sqrt(x*x+y*y)>20.0f)out.position={x*0.5f+prevx,y*0.5f+prevy};
                    }
                    out.events={{0xbe883c,0,0,Map},{0xb89e14,bits(out.position.x+lcx),bits(out.position.y+lcy),present?Tile:0}};
                    if(present&&avatarflag&&!collision)out.position=fallback;
                }
            }
        } else throw std::runtime_error("unknown root");
        return out;
    }
};
}
