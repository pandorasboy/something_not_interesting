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

template<class Background>
bool hasSheets(int width,int height,Background background) {
    if(!validGrid(width,height)) return false;
    for(int y=0;y<height;++y)
        for(int x=0;x<width;++x)
            if(sheetType(background(x,y))) return true;
    return false;
}

inline int tempo(float intervalSeconds) {
    if(!std::isfinite(intervalSeconds) || intervalSeconds<.074f || intervalSeconds>.76f) return 100;
    const int bpm=static_cast<int>(std::lround(15.f/intervalSeconds));
    return std::max(20,std::min(200,bpm));
}

template<class Background>
bool encode(int width,int height,int bpm,Background background,
            std::vector<uint8_t>& out,std::string& error) {
    error.clear();
    out.clear();
    if(!validGrid(width,height) || bpm<20 || bpm>200) {
        error="World sheet is unavailable";
        return false;
    }

    // Stock 4.03 walks columns inside each 14-row staff, then advances to
    // the next staff. Preserve all gaps and pad rows in a partial last staff.
    const int capacity=std::min(maxColumns,width*((height+staffRows-1)/staffRows));
    std::vector<uint8_t> staff(capacity*staffRows,0);
    int columns=0;
    for(int y=0;y<height;++y) {
        const int firstColumn=(y/staffRows)*width;
        const int row=y%staffRows;
        for(int x=0;x<width;++x) {
            const auto type=sheetType(background(x,y));
            if(!type)continue;
            const int column=firstColumn+x;
            if(column>=capacity) {
                error="World sheet exceeds the GMSF column limit";
                return false;
            }
            staff[row*capacity+column]=type;
            columns=std::max(columns,column+1);
        }
    }
    if(!columns) {
        error="No real sheets to export";
        return false;
    }

    out={'G','M','S','F',1,15,static_cast<uint8_t>(bpm),0,
         static_cast<uint8_t>(columns),static_cast<uint8_t>(columns>>8),staffRows,0};
    out.reserve(12+staffRows*columns+9);
    for(int row=0;row<staffRows;++row) {
        auto start=staff.begin()+row*capacity;
        out.insert(out.end(),start,start+columns);
    }
    out.insert(out.end(),{'M','E','T','A',0,'F','S','M','G'});
    return true;
}
}
