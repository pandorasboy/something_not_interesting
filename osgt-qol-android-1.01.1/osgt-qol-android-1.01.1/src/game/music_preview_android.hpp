#pragma once
#include "music_preview.hpp"

namespace music_android {
struct Entry { std::string name; music_preview::Song song; };
extern music_preview::Preview preview;
extern std::vector<Entry> songs;
extern size_t selected;
extern int originX, originY;
extern std::string status;
extern bool preparing;
void initialize();
bool openPicker();
void refreshSongs();
void select(size_t i,const void* world);
bool place(int x,int y,int width,int height);
void togglePlayback();
void tick(const void* world);
void clear();
}
