#pragma once
#include <cmath>
#include <string>
#include <map>
namespace stock_music_403 {
// The native accumulator consumes the smoothed game delta, not wall time.
// Substitute elapsed time only for the music accumulator, with native
// catch-up behavior unchanged. Long pauses use the stock behavior.
inline float correctedAccumulator(float accumulator,float interval,int smoothed,double elapsedMs) {
    if(!std::isfinite(accumulator)||!std::isfinite(interval)||interval<=0.f||
       interval>2.f||smoothed<0||smoothed>100||elapsedMs<=0||elapsedMs>100||
       !std::isfinite(elapsedMs))return accumulator;
    return accumulator+static_cast<float>((elapsedMs-smoothed)*.001);
}
inline bool isSheetNote(const std::string& name) {
    return name.size()>16&&name.size()<96&&name.compare(0,12,"audio/notes/")==0&&
           name.compare(name.size()-4,4,".wav")==0&&name.find("..")==std::string::npos;
}
struct PathCache {
    struct Entry {std::string path;double expires;};
    std::map<std::string,Entry> paths;
    void clear(){paths.clear();}
    template<class Resolve> std::string get(const std::string& name,double now,Resolve resolve) {
        auto i=paths.find(name);
        if(i!=paths.end()&&now<i->second.expires&&now>=i->second.expires-30000.)return i->second.path;
        auto result=resolve();
        if(!result.empty()) {
            if(paths.size()>=512&&i==paths.end())paths.clear();
            paths[name]={result,now+30000.};
        }
        return result;
    }
};
void initialize();
}
