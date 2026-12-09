#pragma once
#include "gt403/music.hpp"
#include <cstdint>
#include <optional>
#include <string>
namespace gt403 {
// Semantic tile view, not native object layout. Valid storage during each visit.
struct SongTile {
    std::uint16_t foreground=0,background=0,repeat_0c=0;
    bool extra_present=false;
    int extra_value_34=0;
    std::string extra_text_18;
};
struct SongNote {
    const char* instrument;
    int index;
};
std::optional<SongNote> ClassifySongNote(std::uint16_t background,int row);
struct SongAdvanceBridge {
    virtual ~SongAdvanceBridge()=default;
    // Original requires the world's lock pointer, with extra byte 9 bit 4 clear.
    virtual bool music_lock_allows()=0;
    virtual int map_width()=0;
    virtual int map_height()=0;
    virtual const SongTile* tile_at(int column,int row)=0;
    // Models the item-manager lookup (stride 0x470, field +4).
    virtual int item_type(const SongTile&)=0;
    virtual void play_super_music(int value,const std::string&)=0;
    virtual std::uint64_t get_game_logic()=0;
    virtual bool notes_muted(std::uint64_t game_logic)=0;
    virtual void play_sound_as_music(std::uint64_t game_logic,const std::string&,float gain)=0;
};
// Two 14-word arrays within the same 0x70-byte region cleared by CalculateSongEnds.
std::int32_t SongRepeatStart(const SongState&,unsigned row);
std::int32_t SongRepeatCount(const SongState&,unsigned row);
void StoreSongRepeatStart(SongState&,unsigned row,std::int32_t);
void StoreSongRepeatCount(SongState&,unsigned row,std::int32_t);
// Valid map/lock/extra storage; returned tiles have ordinary nonnegative row indices.
// field_150 is the observed renderer string that blocks ordinary note dispatch when nonempty.
void AdvanceSong(SongState&,const std::string& field_150,SongAdvanceBridge&);
}
