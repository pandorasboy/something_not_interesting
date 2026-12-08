#pragma once
#include "music_preview.hpp"

namespace music_android {
struct Entry { std::string name; music_preview::Song song; };
extern music_preview::Preview preview;
extern std::vector<Entry> songs;
extern size_t selected;
extern std::string status;
extern bool preparing;
void initialize();
bool openPicker();
void refreshSongs();
void select(size_t i,const void* world);
bool place(int width,int height);
void togglePlayback();
void setBpm(int value);
void tick(const void* world);
void clear();
bool prepareStockMixer(const std::vector<std::pair<std::string,std::string>>& files);
int stockMixerState();
bool queueStockNote(const std::string& key,float gain,int delayMs);
void stopStockMixer();
}
