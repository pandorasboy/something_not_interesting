#pragma once
#include <cstddef>
#include <cstdint>
namespace stock_music_preload {
// Bounds-checked conversion of a native staff column to its next column.
// Native AdvanceSong wraps horizontally into the next 14-row staff.
inline int nextColumn(int column,int first,int last,int width,int height) {
    if(width<=0||width>1024||height<=0||height>1024||first<0||last<first||
       last>=width*height||column<first||column>last)return -1;
    const int row=column/width,col=column%width;
    const int next=col+1<width?column+1:(row+14)*width;
    return next>last?first:next;
}
inline bool quietFrame(float accumulator,float step,int delta) {
    return step>=.075f&&step<=.75f&&accumulator>=0&&delta>=0&&delta<=50&&
           accumulator+delta*.001f<step-.025f;
}
}
