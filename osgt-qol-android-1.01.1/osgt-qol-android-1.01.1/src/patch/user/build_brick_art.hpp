#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <vector>

namespace browser_ui {

struct BrickBounds { int left, top, right, bottom; };
struct BuildPalette { uint32_t fill=0xa7d7e9ffu, ink=0x225871ffu; };

constexpr int kBuildArtEdge=128;
constexpr int kBuildTextureEdge=256;
constexpr size_t kTextureHeaderSize=124;

// Two unequal bricks in each row, with the mortar joint alternating sides.
constexpr BrickBounds kBuildBricks[] = {
    {29,28,52,43}, {55,28,96,43},
    {33,45,72,60}, {75,45,102,60},
    {29,62,52,77}, {55,62,96,77},
    {33,79,72,94}, {75,79,102,94},
};

inline float buildOpacity(float idle,bool held) {
    // Leave room for a visible press even with bright stock controls.
    const float resting=std::max(0.f,std::min(.58f,idle));
    return held ? std::min(.78f,resting+.22f) : resting;
}

inline uint32_t textureWord(const uint8_t* bytes) {
    return uint32_t(bytes[0]) | (uint32_t(bytes[1])<<8) | (uint32_t(bytes[2])<<16) | (uint32_t(bytes[3])<<24);
}

inline BuildPalette stockBuildPalette(const uint8_t* texture,size_t size) {
    const BuildPalette fallback;
    if (!texture || size<kTextureHeaderSize || std::memcmp(texture,"RTTXTR",6)!=0) return fallback;
    const auto h=textureWord(texture+8),w=textureWord(texture+12);
    if (!w || !h || w>512 || h>512 || textureWord(texture+16)!=0x1401 ||
        texture[28]!=1 || texture[29] || textureWord(texture+32)!=1 ||
        textureWord(texture+100)!=h || textureWord(texture+104)!=w ||
        textureWord(texture+108)!=w*h*4 || size!=kTextureHeaderSize+w*h*4) return fallback;

    struct Swatch {
        uint32_t count=0,r=0,g=0,b=0;
        uint32_t color() const {
            auto rounded=[&](uint32_t sum) { return (sum+count/2)/count; };
            return (rounded(r)<<24) | (rounded(g)<<16) | (rounded(b)<<8) | 0xffu;
        }
        uint32_t light() const { return (r+2*g+b)/(4*count); }
    };
    std::map<unsigned,Swatch> colors;
    for (size_t i=kTextureHeaderSize;i<size;i+=4) {
        const auto* p=texture+i;
        // Ignore the transparent antialiased edge and near-black shadow.
        if (p[3]<160 || p[2]<p[0] || p[0]+2*p[1]+p[2]<160) continue;
        const unsigned key=((p[0]>>4)<<8) | ((p[1]>>4)<<4) | (p[2]>>4);
        auto& sample=colors[key];
        ++sample.count;
        sample.r+=p[0]; sample.g+=p[1]; sample.b+=p[2];
    }
    const Swatch* fill=nullptr;
    for (const auto& entry:colors) {
        const auto& swatch=entry.second;
        if (swatch.light()>=115 && (!fill || swatch.count>fill->count)) fill=&swatch;
    }
    if (!fill) return fallback;
    const Swatch* ink=nullptr;
    for (const auto& entry:colors) {
        const auto& swatch=entry.second;
        if (swatch.light()+35<=fill->light() && (!ink || swatch.count>ink->count)) ink=&swatch;
    }
    return {fill->color(),ink ? ink->color() : fallback.ink};
}

inline std::vector<uint8_t> makeBuildTexture(BuildPalette palette) {
    constexpr unsigned edge=kBuildTextureEdge;
    constexpr unsigned bytes=edge*edge*4;
    constexpr float step=float(kBuildArtEdge)/edge;
    std::vector<uint8_t> texture(kTextureHeaderSize+bytes);
    std::memcpy(texture.data(),"RTTXTR",6);
    auto put=[&](size_t offset,unsigned word) {
        for (size_t i=0;i<4;++i) texture[offset+i]=static_cast<uint8_t>(word>>(8*i));
    };
    put(8,edge); put(12,edge); put(16,0x1401); put(20,edge); put(24,edge);
    put(28,1); put(32,1); put(100,edge); put(104,edge); put(108,bytes);
    auto coverage=[](float distance) { return std::max(0.f,std::min(1.f,.5f+distance/(2*step))); };

    for (unsigned row=0;row<edge;++row) for (unsigned col=0;col<edge;++col) {
        const float x=(col+.5f)*step,y=(row+.5f)*step;
        const float radius=std::hypot(x-64.f,y-64.f);
        const float alpha=coverage(59.f-radius);
        if (alpha<=0) continue;
        float fill=coverage(55.f-radius);
        for (const auto& brick:kBuildBricks) {
            const float dx=std::max(brick.left+1.f-x,x-(brick.right-1.f));
            const float dy=std::max(brick.top+1.f-y,y-(brick.bottom-1.f));
            if (dx>1.5f || dy>1.5f) continue;
            const float d=std::hypot(std::max(0.f,dx),std::max(0.f,dy))+std::min(0.f,std::max(dx,dy));
            fill*=1.f-coverage(1.f-d);
            break;
        }
        auto* pixel=texture.data()+kTextureHeaderSize+((edge-1-row)*edge+col)*4;
        for (unsigned c=0;c<3;++c) {
            const unsigned shift=24-8*c;
            const auto ink=(palette.ink>>shift)&0xffu, face=(palette.fill>>shift)&0xffu;
            pixel[c]=static_cast<uint8_t>(ink*(1.f-fill)+face*fill+.5f);
        }
        pixel[3]=static_cast<uint8_t>(alpha*255.f+.5f);
    }
    return texture;
}

} // namespace browser_ui
