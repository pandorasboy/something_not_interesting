#pragma once
#include <cstdint>
namespace stock_music {
struct Key {
    const void* renderer;
    const void* world;
    const void* tiles;
    int width,height;
    unsigned revision;
    bool operator==(const Key& b) const {
        return renderer==b.renderer&&world==b.world&&tiles==b.tiles&&width==b.width&&height==b.height&&revision==b.revision;
    }
};
struct ScanCache {
    Key key{};
    bool valid[2]={false,false};
    int result[2]={-1,-1};
    double timestamp[2]={0,0};
    void clear() {valid[0]=valid[1]=false;}
    template<class Scan> int find(const Key& next,bool last,bool dirty,double now,Scan scan) {
        if(!(key==next)) {key=next;clear();}
        const unsigned i=last?1:0;
        if(dirty) {clear();return scan();}
        // Periodic fallback prevents stale results if an unusual tile change
        // does not advance the native dirty version.
        if(!valid[i]||now<timestamp[i]||now-timestamp[i]>=12000.0) {
            result[i]=scan();timestamp[i]=now;valid[i]=true;
        }
        return result[i];
    }
};
void initialize();
void invalidate();
}
