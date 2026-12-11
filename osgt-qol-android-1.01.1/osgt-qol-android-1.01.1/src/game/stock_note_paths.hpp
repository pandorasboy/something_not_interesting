#pragma once

#include <string>
#include <unordered_map>

namespace stock_music {

inline bool isSheetSample(const std::string& path) {
    constexpr size_t prefixSize=12; // audio/notes/
    if (path.size()<=prefixSize+4 || path.size()>80 ||
        path.compare(0,prefixSize,"audio/notes/")!=0 ||
        path.compare(path.size()-4,4,".wav")!=0) return false;
    for (size_t i=prefixSize;i<path.size()-4;++i) {
        const char ch=path[i];
        if ((ch<'a' || ch>'z') && (ch<'0' || ch>'9') && ch!='_') return false;
    }
    return true;
}

class NotePaths {
public:
    void setWorld(const void* world) {
        if (world_==world) return;
        reset();
        world_=world;
    }

    void reset() { resolved_.clear(); }

    template<class Resolve>
    std::string resolve(const std::string& path,Resolve resolveNative,bool& reused) {
        reused=false;
        if (!world_ || !isSheetSample(path)) return resolveNative();
        const auto found=resolved_.find(path);
        if (found!=resolved_.end()) {
            reused=true;
            return found->second;
        }
        auto result=resolveNative();
        if (!result.empty() && result.size()<=512 && resolved_.size()<512)
            resolved_.emplace(path,result);
        return result;
    }
private:
    const void* world_=nullptr;
    std::unordered_map<std::string,std::string> resolved_;
};

}
