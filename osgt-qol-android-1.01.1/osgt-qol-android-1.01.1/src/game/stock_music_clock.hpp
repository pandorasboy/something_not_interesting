#pragma once
#include <cmath>
#include <cstdint>
#include <cstring>
namespace stock_music_clock {
// Actual monotonic interval between the same point in consecutive renderer
// updates. Never accumulate suspended time or create a catch-up note burst.
struct FrameClock {
    const void* renderer=nullptr;
    const void* world=nullptr;
    const void* tiles=nullptr;
    double previous=0;
    float interval=0;
    bool primed=false;
    void reset(){primed=false;}
    bool correction(const void* r,const void* w,const void* t,bool active,
                    double now,float step,int stockDelta,float accumulator,float& adjusted) {
        if(!active||!r||!w||!t||!std::isfinite(now)||!std::isfinite(step)||
           step<.025f||step>2.f||!std::isfinite(accumulator)||accumulator<0.f||
           accumulator>step*2.f+.001f||stockDelta<0||stockDelta>100) {
            reset();return false;
        }
        const double elapsed=now-previous;
        const bool ready=primed&&renderer==r&&world==w&&tiles==t&&interval==step;
        renderer=r;world=w;tiles=t;previous=now;interval=step;primed=true;
        if(!ready||elapsed<=0||elapsed>100.)return false;
        // The stock code will immediately add stockDelta/1000. Keep the
        // native accumulator, replacing only the upcoming contribution.
        // A briefly negative pre-add value is valid; the post-add phase
        // is nonnegative and remains subject to the original cap.
        adjusted=accumulator+static_cast<float>((elapsed-stockDelta)/1000.);
        return true;
    }
};
// Explicit fingerprints from the uploaded 4.03 AArch64 ELF. In particular,
// match the exact camera return address and the complete music-delta block.
// All offsets are relative to WorldRenderer::OnUpdate, not ASLR addresses.
struct Word {unsigned offset;uint32_t value;};
constexpr unsigned kCameraReturn=0xa4;
constexpr Word kUpdateWords[]={
    {0x000,0xd10243ffu},{0x078,0x91026260u},{0x0a0,0x97f0997cu},
    {0x20c,0xf9400668u},{0x210,0xf940c108u},{0x218,0xf9401508u},
    {0x21c,0x39402508u},{0x220,0x37200468u},{0x224,0x97ef7183u},
    {0x228,0xbd41e801u},{0x22c,0xbd417660u},{0x230,0xbd416e63u},
    {0x238,0x5e21d821u},{0x23c,0x1e291821u},{0x244,0x1e212861u},
    {0x24c,0xbd016e61u},{0x26c,0x97f033c1u},{0x288,0xbd016e61u}
};
template<class T> inline T read(const void* p,unsigned off) {
    T v;std::memcpy(&v,static_cast<const unsigned char*>(p)+off,sizeof(v));return v;
}
inline bool matches(const void* p) {
    if(!p)return false;
    for(const auto& w:kUpdateWords)if(read<uint32_t>(p,w.offset)!=w.value)return false;
    return true;
}
}
