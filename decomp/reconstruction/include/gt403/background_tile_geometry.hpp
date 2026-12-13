#pragma once
#include <cmath>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <vector>

namespace gt403::BackgroundTileGeometry {
using U=std::uint64_t;
using Bytes=std::vector<std::uint8_t>;
inline float from_bits(std::uint32_t x){float y;std::memcpy(&y,&x,4);return y;}
inline std::uint32_t bits(float x){std::uint32_t y;std::memcpy(&y,&x,4);return y;}
inline std::uint32_t get(const Bytes& b,std::size_t o){
    std::uint32_t x=0;for(unsigned i=0;i<4;++i)x|=std::uint32_t(b.at(o+i))<<(8*i);return x;
}
inline void put(Bytes& b,std::size_t o,std::uint32_t x){
    for(unsigned i=0;i<4;++i)b.at(o+i)=std::uint8_t(x>>(8*i));
}
inline void Parallax(Bytes& object,std::int32_t tick,float threshold,float divisor,float x,float y){
    if(object.size()<0x445 || !std::isfinite(threshold)||threshold<=0 || !std::isfinite(divisor)||divisor<=0)
        throw std::invalid_argument("domain");
    if(!object[0x1c]&&!object[0x1d])return;
    if(object[0x444]){
        put(object,0x43c,bits(x));put(object,0x440,bits(y));object[0x444]=0;
    }
    const float dx=from_bits(get(object,0x43c))-x,dy=from_bits(get(object,0x440))-y;
    const float xx=dx*dx,yy=dy*dy;
    const float length=std::sqrt(xx+yy);
    if(length<=threshold){
        const float factor=(float(tick)/divisor)*from_bits(get(object,0x20));
        if(object[0x1c])put(object,0x24,bits(dx*factor));
        if(object[0x1d])put(object,0x28,bits(factor*dy));
    }
    put(object,0x43c,bits(x));put(object,0x440,bits(y));
}
inline U Tile(unsigned kind,std::uint32_t width,std::uint32_t height,U base,float mul,
              float ax,float ay,float bx,float by){
    if(kind!=1&&kind!=2)throw std::invalid_argument("kind");
    float x,y;
    if(kind==1){x=(ax+bx)*0.5f;y=(ay+by)*0.5f;}
    else {
        const float right=ax+bx,bottom=ay+by;
        x=ax+(right-ax)*0.5f;y=ay+(bottom-ay)*0.5f;
    }
    if(x<0||y<0)return 0;
    const float xf=x*mul,yf=y*mul;
    if(!std::isfinite(xf)||!std::isfinite(yf)||xf<0||yf<0||xf>=2147483648.f||yf>=2147483648.f)
        throw std::invalid_argument("coordinate domain");
    const auto ix=static_cast<std::uint32_t>(xf),iy=static_cast<std::uint32_t>(yf);
    if(ix>=width||iy>=height)return 0;
    return base+0x98*(U(iy)*width+ix);
}
}
