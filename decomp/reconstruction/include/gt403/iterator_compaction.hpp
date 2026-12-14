#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>
namespace gt403::IteratorCompaction {
using U=std::uint64_t;
using Bytes=std::vector<std::uint8_t>;
using Event=std::array<U,3>;
struct Result{U position;Bytes payload;std::vector<Event> events;};
inline Result Compact(U first,unsigned stride,const std::vector<unsigned>& hits,Bytes payload,const std::vector<Bytes>& snapshots){
    constexpr U base=0xa00100;
    if(!stride||stride>64||first<base||first-base>stride||hits.size()>15||payload.size()!=17*stride||snapshots.size()!=hits.size())
        throw std::invalid_argument("domain");
    std::vector<U> positions;
    for(std::size_t i=0;i<hits.size();++i)positions.push_back(first+i*stride);
    std::vector<Event> events;
    auto remove=[&](U p){
        auto v=hits.at((p-first)/stride);if(v>1)throw std::invalid_argument("predicate");
        events.push_back({0,p,v});return v!=0;
    };
    auto dest=std::find_if(positions.begin(),positions.end(),remove);
    if(dest!=positions.end()){
        for(auto source=dest+1;source!=positions.end();++source){
            if(!remove(*source)){
                const auto& snapshot=snapshots.at((*source-first)/stride);
                if(snapshot.size()!=stride)throw std::invalid_argument("snapshot");
                std::copy(snapshot.begin(),snapshot.end(),payload.begin()+(*dest-base));
                events.push_back({1,*dest,*source});++dest;
            }
        }
    }
    return {dest==positions.end()?first+positions.size()*stride:*dest,std::move(payload),std::move(events)};
}
}
