#pragma once

#include "music_preview.hpp"
#include <cmath>

namespace music_export {
constexpr int staffRows=14;
constexpr int maxColumns=4096;

inline uint8_t sheetType(int background) {
    if(background<412 || background>10832 || (background&1)) return 0;
    const int type=music_preview::typeForItem(background);
    return type==15 ? 0 : static_cast<uint8_t>(type);
}

inline bool validGrid(int width,int height) {
    // Native tile coordinates are bytes.
    return width>0 && width<=256 && height>0 && height<=256;
}

struct Tile {
    int background=0;
    bool hasRack=false;
    const std::string* rackPattern=nullptr;
    int rackVolume=0;
};

struct RackCounts {
    unsigned exported=0, unavailable=0, unsupported=0, overlaps=0;

    std::string summary() const {
        if(!(exported || unavailable || unsupported || overlaps)) return {};
        std::string result="Racks exported: "+music_preview::decimal(exported);
        if(unavailable) result+=", unavailable: "+music_preview::decimal(unavailable);
        if(unsupported) result+=", unsupported: "+music_preview::decimal(unsupported);
        if(overlaps) result+=", overlapping sheets: "+music_preview::decimal(overlaps);
        return result;
    }
};

using RackBytes=std::array<uint8_t,11>;

inline bool rackNote(char instrument,char key,char accidental,uint8_t& type,uint8_t& row) {
    static const char instruments[]="PBDSFGVLET";
    static const uint8_t types[]={1,4,7,9,16,20,23,26,29,32};
    static const char rows[]="BAGFEDCbagfedc";
    const auto* group=std::strchr(instruments,instrument);
    const auto* pitch=std::strchr(rows,key);
    if(!instrument || !key || !group || !pitch) return false;
    const int change=accidental=='-'?0:accidental=='#'?1:accidental=='b'?2:-1;
    if(change<0 || (instrument=='D' && change!=0)) return false;
    type=types[group-instruments]+change;
    row=static_cast<uint8_t>(pitch-rows);
    return true;
}

// 4.03 playback accepts three-character notes, with optional ASCII spaces.
// GMSF has five slots and has no sharp/flat drum settings.
inline bool decodeRack(const std::string& pattern,int volume,RackBytes& bytes) {
    if(volume<0 || volume>100 || pattern.size()>64) return false;
    RackBytes result{};
    size_t slots=0;
    for(size_t i=0;i<pattern.size();) {
        if(pattern[i]==' ') { ++i; continue; }
        if(slots==5 || pattern.size()-i<3 ||
           !rackNote(pattern[i],pattern[i+1],pattern[i+2],result[2*slots],result[2*slots+1]))
            return false;
        ++slots;
        i+=3;
    }
    if(!slots)return false;
    result[10]=static_cast<uint8_t>(volume);
    bytes=result;
    return true;
}

template<class ReadTile>
bool hasSheets(int width,int height,ReadTile readTile) {
    if(!validGrid(width,height)) return false;
    for(int y=0;y<height;++y)
        for(int x=0;x<width;++x) {
            const auto tile=readTile(x,y);
            if(sheetType(tile.background)) return true;
            RackBytes bytes;
            if(tile.hasRack && tile.rackPattern &&
               decodeRack(*tile.rackPattern,tile.rackVolume,bytes)) return true;
        }
    return false;
}

inline int tempo(float intervalSeconds) {
    if(!std::isfinite(intervalSeconds) || intervalSeconds<.074f || intervalSeconds>.76f) return 100;
    const int bpm=static_cast<int>(std::lround(15.f/intervalSeconds));
    return std::max(20,std::min(200,bpm));
}

template<class ReadTile>
bool encode(int width,int height,int bpm,ReadTile readTile,
            std::vector<uint8_t>& out,std::string& error,RackCounts& racks) {
    racks={};
    error.clear();
    out.clear();
    if(!validGrid(width,height) || bpm<20 || bpm>200) {
        error="World sheet is unavailable";
        return false;
    }

    // Stock 4.03 walks columns inside each 14-row staff, then advances to
    // the next staff. Preserve all gaps and pad rows in a partial last staff.
    const int capacity=std::min(maxColumns,width*((height+staffRows-1)/staffRows));
    struct Cell { uint8_t type=0; RackBytes rack{}; };
    std::vector<Cell> staff(capacity*staffRows);
    int columns=0;
    for(int y=0;y<height;++y) {
        const int firstColumn=(y/staffRows)*width;
        const int row=y%staffRows;
        for(int x=0;x<width;++x) {
            const auto tile=readTile(x,y);
            auto type=sheetType(tile.background);
            RackBytes rack{};
            if(tile.hasRack) {
                if(!tile.rackPattern || tile.rackPattern->empty()) ++racks.unavailable;
                else if(!decodeRack(*tile.rackPattern,tile.rackVolume,rack)) ++racks.unsupported;
                else if(type && type!=8) ++racks.overlaps;
                else {
                    type=15;
                    ++racks.exported;
                }
            }
            if(!type)continue;
            const int column=firstColumn+x;
            if(column>=capacity) {
                error="World sheet exceeds the GMSF column limit";
                return false;
            }
            staff[row*capacity+column]={type,rack};
            columns=std::max(columns,column+1);
        }
    }
    if(!columns) {
        error="No exportable sheets or racks";
        return false;
    }

    out={'G','M','S','F',1,15,static_cast<uint8_t>(bpm),0,
         static_cast<uint8_t>(columns),static_cast<uint8_t>(columns>>8),staffRows,0};
    out.reserve(12+staffRows*columns+11*racks.exported+9);
    for(int row=0;row<staffRows;++row) {
        for(int col=0;col<columns;++col) {
            const auto& cell=staff[row*capacity+col];
            out.push_back(cell.type);
            if(cell.type==15) out.insert(out.end(),cell.rack.begin(),cell.rack.end());
        }
    }
    out.insert(out.end(),{'M','E','T','A',0,'F','S','M','G'});
    return true;
}
}
