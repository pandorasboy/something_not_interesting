#pragma once
#include "music_preview.hpp"

class World;
class WorldRenderer;

namespace music_android {
extern music_preview::Preview preview;
extern std::vector<std::string> songs;
extern size_t selected;
extern std::string status;
extern bool preparing;
void initialize();
bool installStockMusicOptimization();
void configureStockMusic(bool optimize,bool trace,const void* world);
void timingBegin(bool enabled,const void* renderer);
void timingEnd(const void* renderer);
bool openPicker();
bool canExportWorldSheet(const World* world);
void exportWorldSheet(const World* world,const WorldRenderer* renderer);
void refreshSongs();
bool deleteSelected(const std::string& expected);
void select(size_t i,const void* world);
bool place(int width,int height);
void togglePlayback();
void setBpm(int value);
void tick(const void* world);
void clear();
}
